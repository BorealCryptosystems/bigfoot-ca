// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"path"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/stretchr/testify/require"
)

func (f *boundPoPFixture) replacementRights(t *testing.T, rights decision.Rights) {
	t.Helper()
	head, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.issuer.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	raw, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	var rules authority.IssuerPolicies
	require.NoError(t, json.Unmarshal(raw, &rules))
	for i := range rules.Certificates {
		rules.Certificates[i].Global = rights
	}
	f.issuer.changeListener(t, proposal.Spec, rules, []issuers.Source{f.issuer.source}, registry.Digest{})
}

func (f *boundPoPFixture) replacementPayload(t *testing.T, key *mlkem.PrivateKey) ([]byte, *acme.Certificate) {
	t.Helper()
	public, err := f.client.GetOrderContext(t.Context(), f.location)
	require.NoError(t, err)
	require.NoError(t, f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL))
	prior, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	cert, err := f.db.GetCertificate(t.Context(), prior.CertificateID)
	require.NoError(t, err)
	id, err := acme.ARIIdentifier(cert.Leaf)
	require.NoError(t, err)
	pub, err := key.PublicKey()
	require.NoError(t, err)
	spki, err := mlkem.MarshalSPKI(pub)
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{
		"identifiers": f.order.Identifiers,
		"popKey":      base64.RawURLEncoding.EncodeToString(spki),
		"replaces":    id,
	})
	require.NoError(t, err)
	return raw, cert
}

// All name authorizations are persisted using the real store transition.
// KEM possession, account authentication and finalization traverse HTTPS/JWS.
func (f *boundPoPFixture) readyReplacement(t *testing.T, raw []byte, key *mlkem.PrivateKey) (string, *acme.Order) {
	t.Helper()
	created, err := f.client.NewTrackedOrderContext(t.Context(), raw)
	require.NoError(t, err)
	for _, url := range created.AuthorizationURLs {
		az, err := f.client.GetAuthzContext(t.Context(), url)
		require.NoError(t, err)
		if az.Identifier.Type == acme.PoP {
			require.NoError(t, f.client.ValidateKEMChallengeContext(t.Context(), az.Challenges[0], key, raw))
		} else {
			stored, err := f.db.GetAuthorization(t.Context(), path.Base(url))
			require.NoError(t, err)
			challenge := stored.Challenges[0]
			challenge.Status = acme.StatusValid
			challenge.AuthorizationID = stored.ID
			require.NoError(t, f.db.UpdateChallenge(t.Context(), challenge))
		}
	}
	order, err := f.db.GetOrder(t.Context(), path.Base(created.ID))
	require.NoError(t, err)
	require.NoError(t, order.UpdateStatus(t.Context(), f.db))
	require.Equal(t, acme.StatusReady, order.Status)
	return created.ID, order
}

func TestRoutedPoPReplacement(t *testing.T) {
	profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, p := range compositekem.Profiles() {
		profiles = append(profiles, mlkem.Profile(p))
	}
	for _, p := range profiles {
		t.Run(string(p), func(t *testing.T) {
			if !p.Available() {
				key, err := mlkem.Generate(p)
				require.Error(t, err)
				require.Nil(t, key)
				return
			}
			testRoutedPoPReplacement(t, p)
		})
	}
}

func testRoutedPoPReplacement(t *testing.T, profile mlkem.Profile) {
	for _, operation := range []registry.Operation{registry.Renew, registry.Rekey} {
		for _, denied := range []bool{false, true} {
			name := string(operation)
			if denied {
				name += "-denied"
			}
			t.Run(name, func(t *testing.T) {
				f := newBoundPoPFixture(t, profile)
				key := f.key
				if operation == registry.Rekey {
					var err error
					key, err = mlkem.Generate(profile)
					require.NoError(t, err)
					t.Cleanup(key.Destroy)
				}
				raw, previous := f.replacementPayload(t, key)
				rights := decision.Rights{
					Issue: decision.Deny,
					Renew: decision.Allow,
					Rekey: decision.Allow,
				}
				f.replacementRights(t, rights)
				location, order := f.readyReplacement(t, raw, key)
				if denied {
					if operation == registry.Renew {
						rights.Renew = decision.Deny
					} else {
						rights.Rekey = decision.Deny
					}
					f.replacementRights(t, rights)
				}
				public, err := f.client.GetOrderContext(t.Context(), location)
				require.NoError(t, err)
				err = f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL)
				if denied {
					var problem *acme.Error
					require.ErrorAs(t, err, &problem)
					require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
					_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(order.ID)), sha256.Sum256([]byte(order.AccountID)))
					require.ErrorIs(t, err, registry.ErrMissing)
					return
				}
				require.NoError(t, err)
				issued, err := f.db.GetOrder(t.Context(), order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusValid, issued.Status)
				cert, err := f.db.GetCertificate(t.Context(), issued.CertificateID)
				require.NoError(t, err)
				reservation, err := f.issuer.store.ByLeaf(cert.Leaf.Raw)
				require.NoError(t, err)
				prior, err := f.issuer.store.ByLeaf(previous.Leaf.Raw)
				require.NoError(t, err)
				require.Equal(t, operation, reservation.Request.Operation)
				require.Equal(t, prior.ID, reservation.Request.Previous)
				require.NotEqual(t, previous.Leaf.SerialNumber.String(), cert.Leaf.SerialNumber.String())
				require.NoError(t, f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL))
				repeat, err := f.db.GetOrder(t.Context(), order.ID)
				require.NoError(t, err)
				require.Equal(t, issued.CertificateID, repeat.CertificateID)
			})
		}
	}
}

func TestRoutedPoPReplacementForeignAccount(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	raw, _ := f.replacementPayload(t, f.key)
	cfg := f.instance.config
	foreign, err := NewACMEClientWithAccountAlgorithmContext(t.Context(),
		f.instance.acmePublicURL+"/"+f.order.ProvisionerID+"/directory", nil, jose.ES256, WithRootFile(cfg.Root[0]))
	require.NoError(t, err)
	t.Cleanup(foreign.client.CloseIdleConnections)
	_, err = foreign.NewTrackedOrderContext(t.Context(), raw)
	var problem *GenericACMEProblemError
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:malformed", problem.Type)
}

// A generation change is a fresh issue even with the same subject key.
func TestRoutedPoPReplacementNewIssuer(t *testing.T) {
	for _, permission := range []decision.Permission{decision.Allow, decision.Deny} {
		name := "allowed"
		if permission == decision.Deny {
			name = "denied"
		}
		t.Run(name, func(t *testing.T) {
			f := newBoundPoPFixture(t, mlkem.MLKEM768)
			raw, _ := f.replacementPayload(t, f.key)
			head, err := f.issuer.store.CurrentRevision()
			require.NoError(t, err)
			proposal, err := f.issuer.store.LoadProposal(head.Candidate)
			require.NoError(t, err)
			doc, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
			require.NoError(t, err)
			var policies authority.IssuerPolicies
			require.NoError(t, json.Unmarshal(doc, &policies))
			next, source, _ := registerNextIssuer(t, f.issuer.store, f.issuer.url+"-replacement")
			spec := proposal.Spec
			spec.Issuers = append(spec.Issuers, next)
			for i := range spec.Bindings {
				if spec.Bindings[i].Protocol == registry.ACME && spec.Bindings[i].Provisioner == f.order.ProvisionerID {
					spec.Bindings[i].Fixed = next.Path.Generation
				}
			}
			rules := listenerRules(spec.Issuers)
			rules.Certificates = policies.Certificates
			rules.Revocation = policies.Revocation
			row := policies.Certificates[0]
			row.Scope.Generation = next.Path.Generation
			row.Scope.Signer = next.Profile
			row.Global = decision.Rights{
				Issue: permission,
				Renew: decision.Allow,
				Rekey: decision.Allow,
			}
			rules.Certificates = append(rules.Certificates, row)
			rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Token: true, Policy: decision.Policy{Scope: row.Scope, Global: decision.Rights{Revoke: decision.Allow}}})
			f.issuer.changeListener(t, spec, rules, []issuers.Source{f.issuer.source, source}, next.CRLScope)
			location, order := f.readyReplacement(t, raw, f.key)
			require.Equal(t, next.Path.Generation, order.Assignment.Path.Generation)
			public, err := f.client.GetOrderContext(t.Context(), location)
			require.NoError(t, err)
			err = f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL)
			if permission == decision.Deny {
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
				_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(order.ID)), sha256.Sum256([]byte(order.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				return
			}
			require.NoError(t, err)
			issued, err := f.db.GetOrder(t.Context(), order.ID)
			require.NoError(t, err)
			cert, err := f.db.GetCertificate(t.Context(), issued.CertificateID)
			require.NoError(t, err)
			recorded, err := f.issuer.store.ByLeaf(cert.Leaf.Raw)
			require.NoError(t, err)
			require.Equal(t, registry.Issue, recorded.Request.Operation)
			require.Equal(t, next.Path, recorded.Request.Path)
			require.Equal(t, f.spki, cert.Leaf.RawSubjectPublicKeyInfo)
		})
	}
}
