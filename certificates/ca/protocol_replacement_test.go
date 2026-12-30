// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"path"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// Name authorization is a persisted fixture precondition. Account authentication,
// replacement reservation, CSR verification, issuance and reads use real HTTPS.
func protocolReadyOrder(t *testing.T, f *preparedACMEFixture, client *ACMEClient, names []string, replaces string) (*acme.Order, string) {
	t.Helper()
	ids := make([]acme.Identifier, len(names))
	for i, name := range names {
		ids[i] = acme.Identifier{Type: acme.DNS, Value: name}
	}
	payload := map[string]any{"identifiers": ids}
	if replaces != "" {
		payload["replaces"] = replaces
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	created, err := client.NewTrackedOrderContext(t.Context(), raw)
	require.NoError(t, err)
	order, err := f.db.GetOrder(t.Context(), path.Base(created.ID))
	require.NoError(t, err)
	for _, id := range order.AuthorizationIDs {
		az, err := f.db.GetAuthorization(t.Context(), id)
		require.NoError(t, err)
		az.Status = acme.StatusValid
		require.NoError(t, f.db.UpdateValidatedAuthorization(t.Context(), az))
	}
	require.NoError(t, order.UpdateStatus(t.Context(), f.db))
	require.Equal(t, acme.StatusReady, order.Status)
	public, err := client.GetOrderContext(t.Context(), created.ID)
	require.NoError(t, err)
	require.Equal(t, replaces, public.Replaces)
	return public, created.ID
}

func protocolRights(t *testing.T, f *preparedACMEFixture, rights decision.Rights, next bool) registry.Path {
	t.Helper()
	head, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.issuer.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	raw, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	var rules authority.IssuerPolicies
	require.NoError(t, json.Unmarshal(raw, &rules))
	spec := proposal.Spec
	sources := []issuers.Source{f.issuer.source}
	selected := spec.Issuers[0]
	var publish registry.Digest
	if next {
		newIssuer, source, _ := registerNextIssuer(t, f.issuer.store, f.issuer.url+"-protocol")
		spec.Issuers = append(spec.Issuers, newIssuer)
		sources = append(sources, source)
		selected = newIssuer
		publish = newIssuer.CRLScope
		for i := range spec.Bindings {
			if spec.Bindings[i].Protocol == registry.ACME && spec.Bindings[i].Provisioner == boundProvisioner {
				spec.Bindings[i].Fixed = newIssuer.Path.Generation
			}
		}
		newRules := listenerRules(spec.Issuers)
		newRules.Certificates = rules.Certificates
		newRules.Revocation = rules.Revocation
		row := rules.Certificates[0]
		row.Scope.Generation = newIssuer.Path.Generation
		row.Scope.Signer = newIssuer.Profile
		newRules.Certificates = append(newRules.Certificates, row)
		newRules.Revocation = append(newRules.Revocation, authority.RevocationGrant{Token: true, Policy: decision.Policy{Scope: row.Scope, Global: decision.Rights{Revoke: decision.Allow}}})
		rules = newRules
	}
	for i := range rules.Certificates {
		if rules.Certificates[i].Scope.Generation == selected.Path.Generation {
			rules.Certificates[i].Global = rights
		}
	}
	f.issuer.changeListener(t, spec, rules, sources, publish)
	return selected.Path
}

func protocolPredecessor(t *testing.T, f *preparedACMEFixture) (*x509.Certificate, string) {
	t.Helper()
	ready, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
	require.NoError(t, err)
	require.NoError(t, f.public.client.FinalizeOrderContext(t.Context(), ready.FinalizeURL, f.csr))
	issued, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
	require.NoError(t, err)
	leaf, _, err := f.public.client.GetCertificateContext(t.Context(), issued.CertificateURL)
	require.NoError(t, err)
	id, err := acme.ARIIdentifier(leaf)
	require.NoError(t, err)
	info, err := f.public.client.GetRenewalInfo(t.Context(), leaf)
	require.NoError(t, err)
	require.NotNil(t, info)
	return leaf, id
}

func protocolCSR(t *testing.T, names ...string) *x509.CertificateRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	return csr
}

func TestProtocolReplacementHTTP(t *testing.T) {
	for _, next := range []bool{false, true} {
		for _, changedKey := range []bool{false, true} {
			for _, allow := range []bool{false, true} {
				name := "same-generation"
				if next {
					name = "next-generation"
				}
				if changedKey {
					name += "/new-key"
				} else {
					name += "/same-key"
				}
				if allow {
					name += "/allowed"
				} else {
					name += "/denied"
				}
				t.Run(name, func(t *testing.T) {
					f := newPreparedACMEFixture(t, decision.Allow, decision.Allow, decision.Algorithm{Name: "ECDSA", Curve: "P-256"})
					old, replaces := protocolPredecessor(t, &f)
					permission := decision.Deny
					if allow {
						permission = decision.Allow
					}
					rights := decision.Rights{Issue: decision.Deny, Renew: decision.Allow, Rekey: decision.Allow}
					operation := registry.Renew
					if changedKey {
						operation = registry.Rekey
					}
					if next {
						rights.Issue = permission
						operation = registry.Issue
					} else if changedKey {
						rights.Rekey = permission
					} else {
						rights.Renew = permission
					}
					selected := protocolRights(t, &f, rights, next)
					order, location := protocolReadyOrder(t, &f, f.public.client, old.DNSNames, replaces)
					csr := f.csr
					if changedKey {
						csr = protocolCSR(t, old.DNSNames...)
					}
					err := f.public.client.FinalizeOrderContext(t.Context(), order.FinalizeURL, csr)
					stored, readErr := f.db.GetOrder(t.Context(), path.Base(location))
					require.NoError(t, readErr)
					if !allow {
						var problem *acme.Error
						require.ErrorAs(t, err, &problem)
						require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
						require.Empty(t, stored.CertificateID)
						require.Equal(t, acme.StatusReady, stored.Status)
						_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
						require.ErrorIs(t, err, registry.ErrMissing)
						protocolReceiptCount(t, &f, stored.AccountID, 1)
						return
					}
					require.NoError(t, err)
					completed, err := f.public.client.GetOrderContext(t.Context(), location)
					require.NoError(t, err)
					require.Equal(t, acme.StatusValid, completed.Status)
					require.Equal(t, replaces, completed.Replaces)
					leaf, chain, err := f.public.client.GetCertificateContext(t.Context(), completed.CertificateURL)
					require.NoError(t, err)
					require.NotEmpty(t, chain)
					require.NoError(t, leaf.CheckSignatureFrom(chain[0]))
					require.Equal(t, csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo)
					receipt, err := f.issuer.store.ByLeaf(leaf.Raw)
					require.NoError(t, err)
					prior, err := f.issuer.store.ByLeaf(old.Raw)
					require.NoError(t, err)
					require.Equal(t, operation, receipt.Request.Operation)
					require.Equal(t, selected, receipt.Request.Path)
					require.Equal(t, prior.ID, receipt.Request.Previous)
					byIntent, err := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
					require.NoError(t, err)
					require.Equal(t, receipt.ID, byIntent.ID)
					ids, _, err := f.issuer.store.Entries(registry.ByAccount(sha256.Sum256([]byte(stored.AccountID))), 0, 10)
					require.NoError(t, err)
					require.Len(t, ids, 2)
				})
			}
		}
	}
}

func TestProtocolClientWithoutARI(t *testing.T) {
	for _, allow := range []bool{false, true} {
		name := "issue-denied"
		if allow {
			name = "issue-allowed"
		}
		t.Run(name, func(t *testing.T) {
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow, decision.Algorithm{Name: "ECDSA", Curve: "P-256"})
			old, _ := protocolPredecessor(t, &f)
			permission := decision.Deny
			if allow {
				permission = decision.Allow
			}
			selected := protocolRights(t, &f, decision.Rights{Issue: permission, Renew: decision.Allow, Rekey: decision.Allow}, true)
			client, err := NewACMEClientWithAccountAlgorithmContext(t.Context(), f.instance.acmePublicURL+"/"+boundProvisioner+"/directory", nil, jose.ES256, WithRootFile(f.instance.config.Root[0]))
			require.NoError(t, err)
			t.Cleanup(client.client.CloseIdleConnections)
			require.NotEqual(t, f.public.client.AccountURL(), client.AccountURL())
			order, location := protocolReadyOrder(t, &f, client, old.DNSNames, "")
			err = client.FinalizeOrderContext(t.Context(), order.FinalizeURL, f.csr)
			stored, readErr := f.db.GetOrder(t.Context(), path.Base(location))
			require.NoError(t, readErr)
			if !allow {
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
				require.Empty(t, stored.CertificateID)
				require.Equal(t, acme.StatusReady, stored.Status)
				_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				protocolReceiptCount(t, &f, stored.AccountID, 0)
				return
			}
			require.NoError(t, err)
			completed, err := client.GetOrderContext(t.Context(), location)
			require.NoError(t, err)
			require.Empty(t, completed.Replaces)
			leaf, _, err := client.GetCertificateContext(t.Context(), completed.CertificateURL)
			require.NoError(t, err)
			receipt, err := f.issuer.store.ByLeaf(leaf.Raw)
			require.NoError(t, err)
			require.Equal(t, registry.Issue, receipt.Request.Operation)
			require.Equal(t, selected, receipt.Request.Path)
			require.Equal(t, registry.Request{}.Previous, receipt.Request.Previous)
		})
	}
}

func protocolReceiptCount(t *testing.T, f *preparedACMEFixture, account string, want int) {
	t.Helper()
	ids, _, err := f.issuer.store.Entries(registry.ByAccount(sha256.Sum256([]byte(account))), 0, 10)
	require.NoError(t, err)
	require.Len(t, ids, want)
}
