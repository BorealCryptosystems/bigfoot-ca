// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestPopulationMergeRevoked(t *testing.T) {
	exerciseIssuerAdministration(t, false, "", issuerAdminTestOptions{merge: func(operator issuerAPIClient, native transitionClient, first observedLeaf) {
		const path = "/issuer-populations"
		type request = authority.PopulationRequest
		call := func(in request) *authority.PopulationView {
			t.Helper()
			v, err := operator.credentials.PopulationWithContext(t.Context(), in)
			require.NoError(t, err, in.Action)
			return v
		}
		apply := func(v *authority.PopulationView) {
			t.Helper()
			call(request{Action: "plan.approve", Fingerprint: v.Fingerprint})
			require.NotNil(t, call(request{Action: "plan.apply", Fingerprint: v.Fingerprint}).Activation)
		}
		filter := func(leaf observedLeaf) decision.SelectionFilter {
			return decision.SelectionFilter{Thumbprint: fmt.Sprintf("%x", sha256.Sum256(leaf.cert.Raw))}
		}
		for _, name := range []string{"alpha", "beta", "target"} {
			apply(call(request{Action: "group.create", Name: name}))
		}
		second := native.issue(t, "second.example", false, uuid.Nil, http.StatusCreated)
		third := native.issue(t, "third.example", false, uuid.Nil, http.StatusCreated)
		move := func(leaf observedLeaf, to string) {
			t.Helper()
			apply(call(request{Action: "group.move", To: to, Select: filter(leaf), Reason: "Prepare merge"}))
		}
		move(first, "alpha")
		move(second, "alpha")
		move(third, "beta")
		merge := request{Action: "group.merge", Groups: []string{"alpha", "beta"}, To: "target", Reason: "Combine groups"}
		stale := call(merge)
		require.Len(t, stale.Moves, 3)
		require.NotNil(t, stale.Plan)
		require.Zero(t, stale.Plan.MergeExclusions)
		call(request{Action: "plan.approve", Fingerprint: stale.Fingerprint})
		native.post(t, "revoke", first.id.String(), map[string]any{}, map[string]any{
			"issuanceId": first.id.String(), "serial": first.cert.SerialNumber.String(), "passive": true, "reasonCode": 1,
		}, http.StatusOK)

		// A later revocation must invalidate the entire approved selection.
		operator.call(t, http.MethodPost, path, request{Action: "plan.apply", Fingerprint: stale.Fingerprint}, http.StatusConflict)
		require.Equal(t, stale.Revision, call(request{Action: "group.list"}).Revision)
		for _, action := range []string{"group.move", "group.split"} {
			operator.call(t, http.MethodPost, path, request{Action: action, From: "alpha", To: "target", Select: filter(first), Reason: "Explicit revoked member"}, http.StatusConflict)
		}
		fresh := call(merge)
		require.Len(t, fresh.Moves, 2)
		require.NotNil(t, fresh.Selection)
		require.Equal(t, 2, fresh.Selection.Matched)
		require.NotNil(t, fresh.Plan)
		require.Equal(t, registry.MergeExclusions{Revoked: 1}, fresh.Plan.MergeExclusions)
		require.Equal(t, fresh.Plan, call(request{Action: "plan.show", Fingerprint: fresh.Fingerprint}).Plan)
		changed := *fresh.Plan
		changed.MergeExclusions = registry.MergeExclusions{}
		require.NotEqual(t, fresh.Plan.Fingerprint(), changed.Fingerprint())
		apply(fresh)
		for _, leaf := range []observedLeaf{second, third} {
			rows := call(request{Action: "group.search", Group: "target", Select: filter(leaf)})
			require.Len(t, rows.Members, 1)
			require.Equal(t, leaf.id, rows.Members[0].Issuance)
			require.Equal(t, rows.Members[0].Assigned, rows.Members[0].Origin)
		}
		revoked := call(request{Action: "group.search", Group: "alpha", Select: decision.SelectionFilter{Expression: `status = "revoked"`}})
		require.Len(t, revoked.Members, 1)
		require.Equal(t, first.id, revoked.Members[0].Issuance)
	}})
}

func TestPopulationInventorySDK(t *testing.T) {
	exerciseIssuerAdministration(t, false, "", issuerAdminTestOptions{merge: func(operator issuerAPIClient, native transitionClient, first observedLeaf) {
		second := native.issue(t, "second.example", false, uuid.Nil, http.StatusCreated)
		expected := map[string]observedLeaf{}
		for _, leaf := range []observedLeaf{first, second} {
			expected[fmt.Sprintf("%x", sha256.Sum256(leaf.cert.Raw))] = leaf
		}
		in := authority.PopulationRequest{Action: "crypto.inventory", Limit: 1}
		var previous *authority.PopulationView
		for i := 0; i < 2; i++ {
			v, err := operator.credentials.PopulationWithContext(t.Context(), in)
			require.NoError(t, err)
			require.Len(t, v.Inventory, 1)
			require.Empty(t, v.Exposure)
			require.Equal(t, 2, v.Summary.Total)
			require.Zero(t, v.Summary.Rows)
			item := v.Inventory[0]
			leaf, ok := expected[item.Thumbprint]
			require.True(t, ok)
			delete(expected, item.Thumbprint)
			require.Equal(t, leaf.cert.Subject.CommonName, item.CN)
			require.Equal(t, leaf.cert.Subject.String(), item.Subject)
			require.Equal(t, leaf.cert.Issuer.String(), item.IssuerDN)
			require.Equal(t, leaf.cert.SerialNumber.String(), item.Serial)
			require.Equal(t, leaf.cert.NotAfter.UTC(), item.Expires)
			for _, name := range leaf.cert.DNSNames {
				require.Contains(t, item.SANs, "DNS:"+name)
			}
			if i == 0 {
				require.NotEmpty(t, v.Cursor)
				previous = v
				in.Cursor = v.Cursor
				altered := in
				altered.Action = "crypto.impact"
				_, err = operator.credentials.PopulationWithContext(t.Context(), altered)
				require.Error(t, err)
			} else {
				require.Empty(t, v.Cursor)
				require.Equal(t, previous.At, v.At)
			}
		}
		native.post(t, "revoke", first.id.String(), map[string]any{}, map[string]any{
			"issuanceId": first.id.String(), "serial": first.cert.SerialNumber.String(), "passive": true, "reasonCode": 1,
		}, http.StatusOK)
		_, err := operator.credentials.PopulationWithContext(t.Context(), in)
		require.Error(t, err)
		in.Cursor = ""
		in.Select.Thumbprint = fmt.Sprintf("%x", sha256.Sum256(first.cert.Raw))
		revoked, err := operator.credentials.PopulationWithContext(t.Context(), in)
		require.NoError(t, err)
		require.Len(t, revoked.Inventory, 1)
		require.Equal(t, "revoked", revoked.Inventory[0].Status)
	}})
}
