// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestBoundACMESignatureProfiles(t *testing.T) {
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	template := &x509.CertificateRequest{DNSNames: []string{"order.example.test"}}
	check := func(t *testing.T, name string, der []byte) {
		t.Helper()
		f := newPreparedACMEFixture(t, decision.Allow, decision.Allow, decision.Algorithm{Name: name})
		ctx := t.Context()
		request, err := casapi.ParseSignatureRequest(der, limits)
		require.NoError(t, err)
		csr, err := request.SignatureProjection()
		require.NoError(t, err)
		ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
		require.NoError(t, err)
		damaged := bytes.Clone(der)
		damaged[len(damaged)-1] ^= 1
		err = f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, &x509.CertificateRequest{Raw: damaged})
		require.Error(t, err)
		unchanged, err := f.db.GetOrder(ctx, f.order.ID)
		require.NoError(t, err)
		require.Equal(t, acme.StatusReady, unchanged.Status)
		_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
		require.ErrorIs(t, err, registry.ErrMissing)
		finalizeErr := f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, csr)
		if finalizeErr != nil {
			for cause, depth := finalizeErr, 0; cause != nil && depth < 8; cause, depth = errors.Unwrap(cause), depth+1 {
				t.Logf("finalization diagnostic %d: %v", depth, cause)
			}
			state, readErr := f.db.GetOrder(ctx, f.order.ID)
			if readErr == nil {
				t.Logf("durable order status: %s", state.Status)
			}
		}
		require.NoError(t, finalizeErr)
		completed, err := f.public.client.GetOrderContext(ctx, f.public.location)
		require.NoError(t, err)
		require.Equal(t, acme.StatusValid, completed.Status)
		leaf, parents, err := f.public.client.GetCertificateContext(ctx, completed.CertificateURL)
		require.NoError(t, err)
		require.NotEmpty(t, parents)
		require.Equal(t, csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo)
		require.NoError(t, composite.CheckMixedIssuer(leaf.Raw, parents[0].Raw, limits))
		stored, err := f.db.GetClassicLocalSignedResult(ctx, f.order.ID)
		require.NoError(t, err)
		require.Equal(t, der, stored.CSR.RawDER())
		require.Equal(t, leaf.Raw, stored.ChainDER[0])
		require.Equal(t, f.order.Assignment, stored.Assignment)
		require.NoError(t, f.public.client.FinalizeOrderContext(ctx, completed.FinalizeURL, csr))
		ids, _, err := f.issuer.store.Entries(registry.ByAccount(sha256.Sum256([]byte(f.order.AccountID))), 0, 10)
		require.NoError(t, err)
		require.Len(t, ids, 1)
	}
	for _, profile := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(profile.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(profile)
			require.NoError(t, err)
			der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
			require.NoError(t, err)
			check(t, profile.String(), der)
		})
	}
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			key, err := slhdsa.GenerateKey(rand.Reader, profile)
			require.NoError(t, err)
			der, err := composite.CreateSLHCertificateRequest(template, key, limits)
			require.NoError(t, err)
			check(t, profile.String(), der)
		})
	}
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		require.NoError(t, err)
		if !profile.Available() {
			require.NotEqual(t, "1", os.Getenv("BIGFOOT_REQUIRE_OPENSSL"), "required composite backend unavailable")
			require.True(t, profile == composite.MLDSA65BrainpoolP256 || profile == composite.MLDSA87BrainpoolP384,
				"unexpected unavailable profile %s", name)
			t.Run(name+"/unavailable", func(t *testing.T) {
				key, err := composite.Generate(profile)
				require.Error(t, err)
				require.Nil(t, key)
			})
			continue
		}
		t.Run(name, func(t *testing.T) {
			key, err := composite.Generate(profile)
			require.NoError(t, err)
			der, err := composite.CreateCertificateRequest(template, key, limits)
			require.NoError(t, err)
			check(t, name, der)
		})
	}
}

// Exercise the same adapter below HTTP so operational failures retain their
// private cause in the local test report rather than in a public ACME problem.
func TestBoundACMETypedAdapter(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	require.NoError(t, err)
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{DNSNames: []string{"order.example.test"}}, key, limits)
	require.NoError(t, err)
	request, err := casapi.ParseSignatureRequest(der, limits)
	require.NoError(t, err)
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow, decision.Algorithm{Name: profile.String()})
	require.NoError(t, f.order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov))
}

func TestBoundACMEProvisionerProfileRefusal(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	require.NoError(t, err)
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{DNSNames: []string{"order.example.test"}}, key, limits)
	require.NoError(t, err)
	request, err := casapi.ParseSignatureRequest(der, limits)
	require.NoError(t, err)
	csr, err := request.SignatureProjection()
	require.NoError(t, err)
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow, decision.Algorithm{Name: profile.String()})
	// The current provisioner restriction is independent of the registry's
	// initial/current certificate policy. Both must authorize the subject.
	f.prov.SignaturePolicy.AllowedProfiles = []string{"ECDSA"}
	ready, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
	require.NoError(t, err)
	err = f.public.client.FinalizeOrderContext(t.Context(), ready.FinalizeURL, csr)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
	unchanged, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusReady, unchanged.Status)
	_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.ErrorIs(t, err, registry.ErrMissing)
}
