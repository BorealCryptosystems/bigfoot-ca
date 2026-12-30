// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"path"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/stretchr/testify/require"
)

// These tests qualify issuance from a persisted device authorization. They
// do not claim interoperability with an external attestation device.
func TestBoundACMEPermanentIdentifier(t *testing.T) {
	for _, name := range []string{"authorized", "sdk", "authorized-empty", "sdk-empty", "foreign-key"} {
		foreignKey := name == "foreign-key"
		t.Run(name, func(t *testing.T) {
			f := newPreparedACMEPolicyFixture(t, decision.Allow, decision.Allow, func(p *provisioner.ACME) {
				p.Challenges = []provisioner.ACMEChallenge{provisioner.HTTP_01, provisioner.DEVICE_ATTEST_01}
			})
			head, err := f.issuer.store.CurrentRevision()
			require.NoError(t, err)
			plan, err := f.issuer.store.LoadProposal(head.Candidate)
			require.NoError(t, err)
			doc, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
			require.NoError(t, err)
			var rules authority.IssuerPolicies
			require.NoError(t, json.Unmarshal(doc, &rules))
			clientOnly, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			require.True(t, ok)
			row := rules.Certificates[0]
			row.Scope.Subject.Extended = clientOnly
			rules.Certificates = append(rules.Certificates, row)
			rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Token: true, Policy: decision.Policy{Scope: row.Scope, Global: decision.Rights{Revoke: decision.Allow}}})
			f.issuer.changeListener(t, plan.Spec, rules, []issuers.Source{f.issuer.source}, registry.Digest{})

			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			raw, err := json.Marshal(map[string]any{
				"identifiers": []acme.Identifier{{Type: acme.PermanentIdentifier, Value: "device-123"}},
			})
			require.NoError(t, err)
			created, err := f.public.client.NewTrackedOrderContext(t.Context(), raw)
			require.NoError(t, err)
			order, err := f.db.GetOrder(t.Context(), path.Base(created.ID))
			require.NoError(t, err)
			require.NotNil(t, order.Assignment)
			require.Len(t, order.AuthorizationIDs, 1)
			az, err := f.db.GetAuthorization(t.Context(), order.AuthorizationIDs[0])
			require.NoError(t, err)
			az.Status = acme.StatusValid
			az.Fingerprint, err = keyutil.Fingerprint(key.Public())
			require.NoError(t, err)
			require.NoError(t, f.db.UpdateValidatedAuthorization(t.Context(), az))
			require.NoError(t, order.UpdateStatus(t.Context(), f.db))
			if foreignKey {
				key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
			}
			cn := "device-123"
			if strings.HasSuffix(name, "-empty") {
				cn = ""
			}
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: cn},
			}, key)
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(der)
			require.NoError(t, err)
			public, err := f.public.client.GetOrderContext(t.Context(), created.ID)
			require.NoError(t, err)
			if strings.HasPrefix(name, "sdk") {
				request, parseErr := casapi.ParseSignatureRequest(csr.Raw, composite.DERLimits{
					MaxBytes:    composite.MaxTransportChainDERBytes,
					MaxDepth:    32,
					MaxElements: 10000,
				})
				require.NoError(t, parseErr)
				err = order.FinalizeBound(t.Context(), f.db, request, f.instance.auth, f.prov)
			} else {
				err = f.public.client.FinalizeOrderContext(t.Context(), public.FinalizeURL, csr)
			}
			if foreignKey {
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
				_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(order.ID)), sha256.Sum256([]byte(order.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				return
			}
			require.NoError(t, err)
			completed, err := f.public.client.GetOrderContext(t.Context(), created.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusValid, completed.Status)
			leaf, chain, err := f.public.client.GetCertificateContext(t.Context(), completed.CertificateURL)
			require.NoError(t, err)
			require.NotEmpty(t, chain)
			require.NoError(t, leaf.CheckSignatureFrom(chain[0]))
			sans, err := x509util.ParseSubjectAlternativeNames(leaf)
			require.NoError(t, err)
			require.Equal(t, []x509util.PermanentIdentifier{{Identifier: "device-123"}}, sans.PermanentIdentifiers)
			require.Equal(t, csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo)
			require.NoError(t, f.public.client.FinalizeOrderContext(t.Context(), public.FinalizeURL, csr))
		})
	}
}
