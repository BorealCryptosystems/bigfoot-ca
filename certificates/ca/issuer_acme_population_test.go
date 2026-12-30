// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/json"
	"path"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestIssuerACMEAccountPopulations(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	other := newBoundOrder(t, f.instance)
	head, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.issuer.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	raw, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	var rules authority.IssuerPolicies
	require.NoError(t, json.Unmarshal(raw, &rules))
	originalRows := append([]decision.Policy{}, rules.Certificates...)
	originalGrants := append([]authority.RevocationGrant{}, rules.Revocation...)
	for _, population := range []struct {
		name   string
		client *ACMEClient
		issue  decision.Permission
	}{
		{"A", f.public.client, decision.Allow}, {"B", other.client, decision.Deny},
	} {
		principal := sha256.Sum256([]byte(path.Base(population.client.AccountURL())))
		proposal.Spec.Bindings = append(proposal.Spec.Bindings, registry.IssuerBinding{
			Protocol: registry.ACME, Provisioner: boundProvisioner, Fixed: f.order.Assignment.Path.Generation,
			Population: population.name, Principals: []registry.Digest{principal},
		})
		for _, row := range originalRows {
			row.Scope.Population = population.name
			row.Global.Issue = population.issue
			rules.Certificates = append(rules.Certificates, row)
		}
		for _, grant := range originalGrants {
			grant.Policy.Scope.Population = population.name
			rules.Revocation = append(rules.Revocation, grant)
		}
	}
	f.issuer.changeListener(t, proposal.Spec, rules, []issuers.Source{f.issuer.source}, registry.Digest{})
	for _, item := range []struct {
		name    string
		client  *ACMEClient
		allowed bool
	}{
		{"A", f.public.client, true}, {"B", other.client, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			created, err := item.client.NewTrackedOrderContext(t.Context(), []byte(`{"identifiers":[{"type":"dns","value":"order.example.test"}]}`))
			require.NoError(t, err)
			stored, err := f.db.GetOrder(t.Context(), path.Base(created.ID))
			require.NoError(t, err)
			require.Equal(t, item.name, stored.Assignment.Population)
			require.Equal(t, f.order.Assignment.Path, stored.Assignment.Path)
			for _, id := range stored.AuthorizationIDs {
				az, err := f.db.GetAuthorization(t.Context(), id)
				require.NoError(t, err)
				challenge := az.Challenges[0]
				challenge.Status = acme.StatusValid
				challenge.AuthorizationID = az.ID
				require.NoError(t, f.db.UpdateChallenge(t.Context(), challenge))
			}
			require.NoError(t, stored.UpdateStatus(t.Context(), f.db))
			ready, err := item.client.GetOrderContext(t.Context(), created.ID)
			require.NoError(t, err)
			err = item.client.FinalizeOrderContext(t.Context(), ready.FinalizeURL, f.csr)
			if !item.allowed {
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
				_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				return
			}
			require.NoError(t, err)
			receipt, err := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
			require.NoError(t, err)
			require.Equal(t, item.name, receipt.Request.Assignment.Population)
		})
	}
}
