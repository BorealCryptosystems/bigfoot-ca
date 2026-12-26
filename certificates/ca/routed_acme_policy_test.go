// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"path"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestBoundACMEInitialProvisionerRestriction(t *testing.T) {
	f := newPreparedACMEPolicyFixture(t, decision.Allow, decision.Allow,
		func(p *provisioner.ACME) {
			p.SignaturePolicy = &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}}
		}, decision.Algorithm{Name: "ML-DSA-44"})
	ctx := t.Context()
	ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
	require.NoError(t, err)
	cfg := f.instance.config
	require.NoError(t, f.instance.Stop())
	f.public.client.client.CloseIdleConnections()
	for _, p := range cfg.AuthorityConfig.Provisioners {
		if p.GetID() == f.order.ProvisionerID {
			p.(*provisioner.ACME).SignaturePolicy.AllowedProfiles = []string{"ML-DSA-44"}
		}
	}
	restarted, err := New(cfg, WithQuiet(true), WithIssuerService(f.issuer.service))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Stop()) })
	serveBudgetListener(t, restarted, restarted.acmeSrv, reuseListener(t, cfg.ACMEAddress))
	f.db = restarted.acmeDB.(*acmedb.DB)
	active, err := restarted.auth.LoadProvisionerByID(f.order.ProvisionerID)
	require.NoError(t, err)
	require.Equal(t, []string{"ML-DSA-44"}, active.(*provisioner.ACME).SignaturePolicy.AllowedProfiles)
	require.True(t, provisioner.AllowsSignatureSubject(active, "classic", "ML-DSA-44"))

	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"order.example.test"},
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	err = f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, csr)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
	retained, err := f.db.GetOrder(ctx, f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusReady, retained.Status)
	_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.ErrorIs(t, err, registry.ErrMissing)

	// The relaxed policy authorizes a new order; only the old order keeps
	// the stricter policy. This checks against disabling the whole route.
	fresh := newBoundOrder(t, restarted)
	order, err := f.db.GetOrder(ctx, path.Base(fresh.location))
	require.NoError(t, err)
	authorization, err := f.db.GetAuthorization(ctx, order.AuthorizationIDs[0])
	require.NoError(t, err)
	authorization.Status = acme.StatusValid
	require.NoError(t, f.db.UpdateValidatedAuthorization(ctx, authorization))
	require.NoError(t, order.UpdateStatus(ctx, f.db))
	public, err := fresh.client.GetOrderContext(ctx, fresh.location)
	require.NoError(t, err)
	require.NoError(t, fresh.client.FinalizeOrderContext(ctx, public.FinalizeURL, csr))
	completed, err := fresh.client.GetOrderContext(ctx, fresh.location)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, completed.Status)
}
