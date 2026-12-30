// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestBoundACMEParameterRestrictions(t *testing.T) {
	for _, tc := range []struct {
		name    string
		subject decision.Algorithm
		policy  *provisioner.SignaturePolicy
		allowed bool
	}{
		{"issue-denied", decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedOperations: []string{"revoke"}}, false},
		{"issue-allowed", decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedOperations: []string{"issue"}}, true},
		{"curve-denied", decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedECDSACurves: []string{"P-384"}}, false},
		{"curve-allowed", decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedECDSACurves: []string{"P-256"}}, true},
		{"size-denied", decision.Algorithm{Name: "RSA", Bits: 2048}, &provisioner.SignaturePolicy{AllowedProfiles: []string{"RSA"}, AllowedRSABits: []uint32{3072}}, false},
		{"size-allowed", decision.Algorithm{Name: "RSA", Bits: 3072}, &provisioner.SignaturePolicy{AllowedProfiles: []string{"RSA"}, AllowedRSABits: []uint32{3072}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPreparedACMEPolicyFixture(t, decision.Allow, decision.Allow, func(p *provisioner.ACME) { p.SignaturePolicy = tc.policy }, tc.subject)
			if tc.subject.Name == "RSA" {
				key, err := rsa.GenerateKey(rand.Reader, int(tc.subject.Bits))
				require.NoError(t, err)
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"order.example.test"}}, key)
				require.NoError(t, err)
				f.csr, err = x509.ParseCertificateRequest(der)
				require.NoError(t, err)
			}
			ready, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
			require.NoError(t, err)
			err = f.public.client.FinalizeOrderContext(t.Context(), ready.FinalizeURL, f.csr)
			if tc.allowed {
				require.NoError(t, err)
				completed, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
				require.NoError(t, err)
				require.Equal(t, acme.StatusValid, completed.Status)
			} else {
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				expectedProblem := "urn:ietf:params:acme:error:unauthorized"
				if tc.name == "issue-denied" {
					// The existing provisioner authorization path wraps this
					// operation refusal as serverInternal. Preview alignment
					// must not change that wire contract or permit issuance.
					expectedProblem = "urn:ietf:params:acme:error:serverInternal"
				}
				require.Equal(t, expectedProblem, problem.Type)
				_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				unchanged, err := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusReady, unchanged.Status)
				require.Empty(t, unchanged.CertificateID)
			}
		})
	}
}
