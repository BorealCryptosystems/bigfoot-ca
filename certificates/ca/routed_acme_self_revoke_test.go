// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/stretchr/testify/require"
	"net/http"
	"testing"
)

func TestBoundACMESelfRevocationProofs(t *testing.T) {
	for _, algorithm := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "RSA", "Ed25519"} {
		t.Run(algorithm, func(t *testing.T) {
			var key crypto.Signer
			var err error
			profile := decision.Algorithm{Name: algorithm}
			jwsAlgorithm := algorithm
			switch algorithm {
			case "RSA":
				key, err = rsa.GenerateKey(rand.Reader, 3072)
				profile.Bits = 3072
				jwsAlgorithm = string(jose.RS256)
			case "Ed25519":
				_, key, err = ed25519.GenerateKey(rand.Reader)
				jwsAlgorithm = string(jose.EdDSA)
			default:
				key = issuerAdminSigningKey(t, algorithm)
			}
			require.NoError(t, err)
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow, profile)
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"order.example.test"}}, key)
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(der)
			require.NoError(t, err)
			order, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
			require.NoError(t, err)
			require.NoError(t, f.public.client.FinalizeOrderContext(t.Context(), order.FinalizeURL, csr))
			order, err = f.public.client.GetOrderContext(t.Context(), f.public.location)
			require.NoError(t, err)
			leaf, chain, err := f.public.client.GetCertificateContext(t.Context(), order.CertificateURL)
			require.NoError(t, err)
			require.NoError(t, leaf.CheckSignatureFrom(chain[0]))
			unknown, err := f.instance.auth.IsCertificateRevoked(t.Context(), chain[0])
			require.NoError(t, err)
			require.False(t, unknown, "an unknown exact leaf is not recorded as revoked")

			receipt, err := f.issuer.store.ByLeaf(leaf.Raw)
			require.NoError(t, err)
			head, err := f.issuer.store.CurrentRevision()
			require.NoError(t, err)
			proposal, err := f.issuer.store.LoadProposal(head.Candidate)
			require.NoError(t, err)
			subject, err := f.issuer.store.IssuedProfile(receipt.ID)
			require.NoError(t, err)
			rules := listenerRules(proposal.Spec.Issuers)
			rules.Revocation = []authority.RevocationGrant{{Self: true, Policy: decision.Policy{
				Scope: decision.Scope{Generation: receipt.Request.Path.Generation, Signer: proposal.Spec.Issuers[0].Profile,
					Protocol: decision.ACME, Provisioner: boundProvisioner, Population: "all", Subject: subject},
				Global: decision.Rights{Revoke: decision.Allow},
			}}}
			f.issuer.changeListener(t, proposal.Spec, rules, []issuers.Source{f.issuer.source}, registry.Digest{})
			reason := 1
			transport := f.public.client.client.Transport
			observed := &expiryResponseStatus{RoundTripper: transport}
			f.public.client.client.Transport = observed
			err = f.public.client.RevokeCertificateWithAccountKeyContext(t.Context(), leaf, &reason)
			f.public.client.client.Transport = transport
			var denied *acme.Error
			require.ErrorAs(t, err, &denied)
			require.Equal(t, int32(http.StatusForbidden), observed.status.Load())
			require.Equal(t, "urn:ietf:params:acme:error:unauthorized", denied.Type)
			revoker := &ACMERevocationClient{client: f.public.client}
			require.NoError(t, revoker.RevokeCertificateWithCertificateKeyContext(t.Context(), leaf, &jose.JSONWebKey{
				Key: key, Algorithm: jwsAlgorithm, Use: "sig",
			}, &reason))
			revoked, err := f.issuer.store.Revocation(receipt.ID)
			require.NoError(t, err)
			require.NoError(t, f.instance.auth.ScopedLists().Publish(t.Context(), revoked.Scope))
			raw, err := f.instance.auth.ScopedLists().Distribution(f.issuer.url)
			require.NoError(t, err)
			crl, err := x509.ParseRevocationList(raw)
			require.NoError(t, err)
			require.NoError(t, crl.CheckSignatureFrom(chain[0]))
			require.Len(t, crl.RevokedCertificateEntries, 1)
			require.Zero(t, leaf.SerialNumber.Cmp(crl.RevokedCertificateEntries[0].SerialNumber))
		})
	}
}
