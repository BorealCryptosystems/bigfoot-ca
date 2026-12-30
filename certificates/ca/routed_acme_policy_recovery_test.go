// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func forbidTestSubject(t *testing.T, instance *CA, guard *registry.Guard, store *registry.Store, spki []byte, provisionerID, accountID string) {
	t.Helper()
	key, err := identity.ParseSPKI(spki)
	require.NoError(t, err)
	ids, next, err := store.Entries(registry.ByKey(key), 0, 2)
	require.NoError(t, err)
	require.Len(t, ids, 1)
	require.Equal(t, uint64(1), next)
	issuance, err := store.Issuance(ids[0])
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256([]byte(provisionerID)), issuance.Request.Provisioner)
	require.Equal(t, sha256.Sum256([]byte(accountID)), issuance.Request.Account)
	profile, err := store.IssuedProfile(ids[0])
	require.NoError(t, err)
	state, err := store.IssuerState(issuance.Request.Path.Generation)
	require.NoError(t, err)
	head, err := store.CurrentRevision()
	require.NoError(t, err)
	scope := decision.Scope{
		Protocol: decision.ACME, Generation: issuance.Request.Path.Generation,
		Signer:  decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
		Subject: profile, Provisioner: provisionerID, Population: issuance.Request.Assignment.EffectivePopulation(),
	}
	_, err = guard.Revoke(t.Context(), store, registry.RevocationAuthorization{
		Request: registry.RevocationRequest{
			Issuance: ids[0], Authority: store.AuthorityID(), Epoch: store.Epoch(), Revision: head.Number,
			Reason: 1, At: time.Now().UTC().Truncate(time.Second),
			Actor: sha256.Sum256([]byte("test-authorized-revoker")),
			Proof: sha256.Sum256([]byte("synthetic-key-compromise-revocation")),
		},
		Facts: decision.Request{Scope: scope, Intent: decision.Revoke, State: state,
			Authorized: true, Proof: decision.AuthorizedRevocation, Account: accountID},
		Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}},
	})
	require.NoError(t, err)
	// Complete the real revocation publication before reopening the issuer.
	// A key block alone must not stand in for a certificate revocation.
	require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), issuance.Request.Publication))
}

func expectWithheldOrder(t *testing.T, client *ACMEClient, location string) {
	t.Helper()
	transport := &expiryResponseStatus{RoundTripper: client.client.Transport}
	require.NotNil(t, transport.RoundTripper)
	client.client.Transport = transport
	result, err := client.GetOrderContext(t.Context(), location)
	require.Nil(t, result)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", problem.Type)
	require.Equal(t, int32(http.StatusForbidden), transport.status.Load())
	wire, err := json.Marshal(problem)
	require.NoError(t, err)
	require.NotContains(t, string(wire), "ACME result delivery is withheld")
	require.NotContains(t, string(wire), "registry:")
	require.NotContains(t, string(wire), "current provisioner")
}

func TestBoundPoPPolicyChangedRecovery(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	raw, _ := f.cut(t, "before-journal")
	f.restart(t, func() {
		for _, entry := range f.instance.config.AuthorityConfig.Provisioners {
			if p, ok := entry.(*provisioner.ACME); ok && p.GetID() == f.order.ProvisionerID {
				p.KEMPolicy = &provisioner.KEMPolicy{AllowedProfiles: []string{string(mlkem.MLKEM512)}}
			}
		}
	})
	expectWithheldOrder(t, f.client, f.location)
	stored, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusProcessing, stored.Status)
	require.Empty(t, stored.CertificateID)
	reserved, err := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.NoError(t, err)
	result, err := f.issuer.store.Receipt(reserved.ID)
	require.NoError(t, err)
	require.Equal(t, raw[0], result.Leaf)
}

func TestBoundACMECompromiseBeforeRecovery(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	f.interruptResult = errors.New("test interruption before result persistence")
	var exact acme.ClassicLocalSignedResult
	f.checkResult = func(result acme.ClassicLocalSignedResult) { exact = result }
	f.sign(t, true)
	forbidTestSubject(t, f.instance, f.issuer.guard, f.issuer.store, f.csr.RawSubjectPublicKeyInfo, f.order.ProvisionerID, f.order.AccountID)
	f.reopen(t)
	expectWithheldOrder(t, f.public.client, f.public.location)
	reserved, err := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.NoError(t, err)
	result, err := f.issuer.store.Receipt(reserved.ID)
	require.NoError(t, err)
	require.Equal(t, exact.ChainDER[0], result.Leaf)
}

func TestBoundPoPCompromiseBeforeRecovery(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	raw, _ := f.cut(t, "before-journal")
	forbidTestSubject(t, f.instance, f.issuer.guard, f.issuer.store, f.spki, f.order.ProvisionerID, f.order.AccountID)
	f.restart(t)
	expectWithheldOrder(t, f.client, f.location)
	reserved, err := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.NoError(t, err)
	result, err := f.issuer.store.Receipt(reserved.ID)
	require.NoError(t, err)
	require.Equal(t, raw[0], result.Leaf)
}

// Removing permission for new effects must not be confused with a prohibition
// on reading an already issued original result.
func TestBoundACMEIssuePolicyAfterSignature(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	f.interruptResult = errors.New("test interruption before result persistence")
	f.sign(t, true)
	f.issuer.acmeRights(t, decision.Deny)
	f.reopen(t)
	order, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, order.Status)
}

// Test the current restrictions independently from permission for a new effect.
// The result was already signed by the real issuer before each restart.
func TestBoundACMECurrentSubjectPolicyRecovery(t *testing.T) {
	cases := []struct {
		name    string
		policy  *provisioner.SignaturePolicy
		allowed bool
	}{
		{"profile", &provisioner.SignaturePolicy{AllowedProfiles: []string{"Ed25519"}}, false},
		{"curve", &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedECDSACurves: []string{"P-384"}}, false},
		{"key-usage", &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedKeyUsages: []string{"keyEncipherment"}}, false},
		{"extended-usage", &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedExtendedKeyUsages: []string{"serverAuth"}}, false},
		{"no-new-issue", &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedOperations: []string{"revoke"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
			f.interruptResult = errors.New("test interruption before result persistence")
			var exact acme.ClassicLocalSignedResult
			f.checkResult = func(result acme.ClassicLocalSignedResult) { exact = result }
			f.sign(t, true)
			f.reopen(t, func() {
				found := false
				for _, entry := range f.instance.config.AuthorityConfig.Provisioners {
					if p, ok := entry.(*provisioner.ACME); ok && p.GetID() == f.order.ProvisionerID {
						p.SignaturePolicy = tc.policy
						if tc.name == "key-usage" || tc.name == "extended-usage" {
							p.Options = &provisioner.Options{X509: &provisioner.X509Options{
								Template: `{"subject":{{ toJson .Subject }},"sans":{{ toJson .SANs }},"keyUsage":["keyEncipherment"],"extKeyUsage":["serverAuth"]}`,
							}}
						}
						found = true
					}
				}
				require.True(t, found)
			})
			if tc.allowed {
				order, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
				require.NoError(t, err)
				require.Equal(t, acme.StatusValid, order.Status)
				stored, err := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				cert, err := f.db.GetCertificate(t.Context(), stored.CertificateID)
				require.NoError(t, err)
				require.Equal(t, exact.ChainDER[0], cert.Leaf.Raw)
			} else {
				expectWithheldOrder(t, f.public.client, f.public.location)
				stored, err := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusProcessing, stored.Status)
				require.Empty(t, stored.CertificateID)
			}
			reserved, err := f.issuer.store.ByIntent(registry.ACME,
				sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
			require.NoError(t, err)
			result, err := f.issuer.store.Receipt(reserved.ID)
			require.NoError(t, err)
			require.Equal(t, exact.ChainDER[0], result.Leaf)
		})
	}
}

func TestBoundACMECurrentSubjectPolicyRecoveryMLDSAIssuer(t *testing.T) {
	f := newPreparedACMEIssuerFixture(t, decision.Allow, decision.Allow,
		func(p *provisioner.ACME) { p.SignaturePolicy = nil }, "bbolt", nil, "ML-DSA-65",
		decision.Algorithm{Name: "ML-DSA-65"})
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"order.example.test"},
	}, key)
	require.NoError(t, err)
	f.csr, err = x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	f.interruptResult = errors.New("cut before adapter result persistence")
	var exact acme.ClassicLocalSignedResult
	f.checkResult = func(result acme.ClassicLocalSignedResult) { exact = result }
	f.sign(t, true)
	require.NotNil(t, f.order.Assignment)
	f.reopen(t)
	loaded, err := f.instance.auth.LoadProvisionerByID(f.order.ProvisionerID)
	require.NoError(t, err)
	current, ok := loaded.(*provisioner.ACME)
	require.True(t, ok)
	require.Nil(t, current.SignaturePolicy)
	order, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, order.Status)
	stored, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	cert, err := f.db.GetCertificate(t.Context(), stored.CertificateID)
	require.NoError(t, err)
	require.Equal(t, exact.ChainDER[0], cert.Leaf.Raw)
	issuer, err := x509.ParseCertificate(exact.ChainDER[1])
	require.NoError(t, err)
	name, err := provisioner.SignatureSubjectName(issuer.PublicKey)
	require.NoError(t, err)
	require.Equal(t, "ML-DSA-65", name)
}
