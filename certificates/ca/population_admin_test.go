// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestPopulationAdministration(t *testing.T) {
	exerciseIssuerAdministration(t, false, "", issuerAdminTestOptions{population: func(operator, observer issuerAPIClient) {
		const path = "/issuer-populations"
		type request = authority.PopulationRequest
		call := func(in request) *authority.PopulationView {
			t.Helper()
			v, err := operator.credentials.PopulationWithContext(t.Context(), in)
			require.NoError(t, err, in.Action)
			return v
		}
		apply := func(draft *authority.PopulationView) *authority.PopulationView {
			t.Helper()
			require.Len(t, draft.Fingerprint, 64)
			require.Nil(t, draft.Activation)
			approved := call(request{Action: "plan.approve", Fingerprint: draft.Fingerprint})
			require.NotNil(t, approved.Approval)
			require.Equal(t, draft.Plan, approved.Plan)
			done := call(request{Action: "plan.apply", Fingerprint: draft.Fingerprint})
			require.NotNil(t, done.Activation)
			require.Equal(t, draft.Revision.Number+1, done.Revision.Number)
			require.Equal(t, done.Revision, done.Activation.Revision)
			return done
		}
		for _, raw := range []string{`{"action":"group.list","action":"group.create"}`, `{"Action":"group.list"}`, `{"action":"group.list","author":"admin"}`, `{"action":"policy.set","policy":{"group":"x","group":"y"}}`} {
			operator.call(t, http.MethodPost, path, raw, http.StatusBadRequest)
		}
		operator.call(t, http.MethodPost, path, request{Action: "group.create", Name: "new", Group: "foreign"}, http.StatusBadRequest)
		operator.call(t, http.MethodPost, path, request{Action: "group.list", Activate: true}, http.StatusBadRequest)
		observer.call(t, http.MethodPost, path, request{Action: "group.list"}, http.StatusForbidden)
		observer.call(t, http.MethodPost, path, request{Action: "group.create", Name: "other"}, http.StatusForbidden)
		body := operator.call(t, http.MethodPost, path, request{Action: "group.list"}, http.StatusOK)
		var direct authority.PopulationView
		require.NoError(t, json.Unmarshal(body, &direct))
		require.Equal(t, call(request{Action: "group.list"}).Groups, direct.Groups)
		require.Len(t, direct.Groups, 1)
		require.Equal(t, registry.DefaultGroupID(direct.Authority), direct.Groups[0].ID)
		draft := call(request{Action: "group.create", Name: "remediation"})
		require.Len(t, call(request{Action: "group.list"}).Groups, 1)
		operator.call(t, http.MethodPost, path, request{Action: "plan.apply", Fingerprint: draft.Fingerprint}, http.StatusConflict)
		observer.call(t, http.MethodPost, path, request{Action: "plan.approve", Fingerprint: draft.Fingerprint}, http.StatusForbidden)
		done := apply(draft)
		replay := call(request{Action: "plan.apply", Fingerprint: draft.Fingerprint})
		require.Equal(t, done.Activation, replay.Activation)
		target := done.Groups[1].ID
		require.Equal(t, target, call(request{Action: "group.show", Group: "remediation"}).Groups[0].ID)
		stale := call(request{Action: "group.create", Name: "stale"})
		require.Len(t, call(request{Action: "plan.list"}).Plans, 2)
		first := call(request{Action: "plan.list", Limit: 1})
		require.NotEmpty(t, first.Cursor)
		more := request{Action: "plan.list", Limit: 1, Cursor: first.Cursor}
		second := call(more)
		require.Empty(t, second.Cursor)
		require.NotEqual(t, first.Plans[0].Fingerprint(), second.Plans[0].Fingerprint())
		preview := call(request{Action: "group.create", Name: "another-preview"})
		require.Equal(t, first.Revision, preview.Revision)
		operator.call(t, http.MethodPost, path, more, http.StatusConflict)
		observer.call(t, http.MethodPost, path, request{Action: "crypto.inventory"}, http.StatusForbidden)
		operator.call(t, http.MethodPost, path, request{Action: "crypto.inventory", Activate: true}, http.StatusBadRequest)
		body = operator.call(t, http.MethodPost, path, request{Action: "crypto.inventory"}, http.StatusOK)
		var inventory authority.PopulationView
		require.NoError(t, json.Unmarshal(body, &inventory))
		require.Len(t, inventory.Inventory, 1)
		require.Empty(t, inventory.Exposure)
		req := request{Action: "crypto.inventory"}
		require.NoError(t, checkCertificatePage(req, &inventory))
		bad := inventory
		bad.Exposure = inventory.Inventory
		require.Error(t, checkCertificatePage(req, &bad))
		bad = inventory
		bad.Inventory = nil
		require.Error(t, checkCertificatePage(req, &bad))
		bad = inventory
		bad.Inventory = []decision.ExposureItem{inventory.Inventory[0]}
		bad.Inventory[0].Thumbprint = "truncated"
		require.Error(t, checkCertificatePage(req, &bad))
		missing := call(request{Action: "crypto.inventory", Select: decision.SelectionFilter{Thumbprint: strings.Repeat("a", 64)}})
		require.Nil(t, missing.Summary)
		require.Empty(t, missing.Inventory)
		require.Len(t, missing.Selection.Unknown, 1)
		require.Empty(t, call(request{Action: "crypto.inventory", Algorithm: "ML-DSA-44"}).Inventory)
		impact := call(request{Action: "crypto.impact", Algorithm: "ECDSA-P256"})
		require.Len(t, impact.Exposure, 1)
		item := impact.Exposure[0]
		require.Equal(t, inventory.Inventory[0].CN, item.CN)
		require.Equal(t, inventory.Inventory[0].Thumbprint, item.Thumbprint)
		require.Equal(t, inventory.Inventory[0].SANs, item.SANs)
		require.Equal(t, "ECDSA-P256", item.Algorithm)
		require.Equal(t, direct.Groups[0].ID.String(), item.Group)
		require.Greater(t, len(item.Roles), 1)
		selector := decision.SelectionFilter{Thumbprint: item.Thumbprint}
		// Simulations take the typed subject. An inventory algorithm filter
		// must not silently simulate rekey with the predecessor's profile.
		wrongField := request{Action: "policy.evaluate", Group: "default", Operation: decision.Rekey, Select: selector, Algorithm: "ML-DSA-44"}
		operator.call(t, http.MethodPost, path, wrongField, http.StatusBadRequest)
		nextSubject, err := decision.ParsePopulationAlgorithm("ML-DSA-44")
		require.NoError(t, err)
		projected := call(request{Action: "policy.evaluate", Group: "default", Operation: decision.Rekey, Select: selector, Subject: nextSubject})
		require.NotNil(t, projected.Decision)
		require.Equal(t, nextSubject, projected.Decision.Subject)
		movement := call(request{Action: "group.move", To: "remediation", Select: selector, Reason: "Affected key"})
		require.Len(t, movement.Moves, 1)
		require.Equal(t, target, movement.Moves[0].To)
		apply(movement)
		operator.call(t, http.MethodPost, path, request{Action: "plan.approve", Fingerprint: stale.Fingerprint}, http.StatusConflict)
		history := call(request{Action: "group.history", Select: selector})
		require.Equal(t, movement.Moves, history.Moves)
		rename := apply(call(request{Action: "group.rename", Group: "remediation", Name: "response", Reason: "Rename without moving"}))
		require.Equal(t, target, rename.Groups[1].ID)
		operator.call(t, http.MethodPost, path, request{Action: "group.archive", Group: "response", Reason: "Still in use"}, http.StatusConflict)
		p256, err := decision.ParsePopulationAlgorithm("ECDSA-P256")
		require.NoError(t, err)
		r := decision.Restriction{ID: "incident", Version: 1, State: decision.Restrict, Reason: "Exercise", Profile: p256, Operations: []decision.Operation{decision.Issue, decision.Renew}, Roles: []decision.CryptoRole{decision.SubjectKey}, AllowException: true}
		applied := apply(call(request{Action: "restriction.set", Restriction: &r, Emergency: true}))
		require.Equal(t, applied.Approval.Actor, applied.Restrictions[0].Author)
		now := applied.At
		e := decision.Exemption{ID: "temporary", Version: 1, RestrictionID: r.ID, TargetVersion: r.Version, Group: "response", PredecessorSHA256: item.Thumbprint, Operation: decision.Renew, Start: now, End: now.Add(30 * 24 * time.Hour), Reason: "One holder", MaxSeconds: 30 * 86400}
		exemption := apply(call(request{Action: "exception.set", Exception: &e}))
		require.Equal(t, exemption.Approval.Actor, exemption.Exceptions[0].Approver)
		summary := call(request{Action: "crypto.summary"})
		require.Equal(t, 1, summary.Summary.ValidExposed)
		after := call(request{Action: "crypto.impact", Algorithm: "ECDSA-P256"})
		require.Len(t, after.Exposure, 1)
		require.Equal(t, item.Thumbprint, after.Exposure[0].Thumbprint)
		require.Equal(t, target.String(), after.Exposure[0].Group)
		require.Equal(t, 1, after.Summary.ValidExposed)
		require.Contains(t, after.Exposure[0].Reasons, r.ID)
		require.Equal(t, []string{e.ID}, after.Exposure[0].Exceptions)
		future := call(request{Action: "crypto.impact", Algorithm: "ECDSA-P256", At: e.End})
		require.Len(t, future.Exposure, 1)
		require.Empty(t, future.Exposure[0].Exceptions)
		r.Version++
		r.State = decision.Prohibit
		r.AllowException = false
		operator.call(t, http.MethodPost, path, request{Action: "restriction.set", Restriction: &r}, http.StatusBadRequest)
		apply(call(request{Action: "exception.revoke", Name: e.ID, Reason: "Close grace"}))
		apply(call(request{Action: "restriction.set", Restriction: &r}))
		require.Equal(t, decision.Prohibit, call(request{Action: "restriction.list"}).Restrictions[0].State)
		require.Empty(t, call(request{Action: "exception.list"}).Exceptions)

		// Mass retirement touches exactly the selected, still usable periods.
		// An archived interval and unrelated profiles must keep their limits.
		next, err := decision.ParsePopulationAlgorithm("ML-DSA-65")
		require.NoError(t, err)
		policy := decision.PopulationPolicy{Version: 1, Windows: []decision.Window{
			{ID: "expired", Operation: decision.Renew, Allow: true, Generation: "predecessor", Profiles: []decision.Algorithm{p256}, End: now, MaxSeconds: 90 * 86400},
			{ID: "current", Operation: decision.Renew, Allow: true, Generation: "predecessor", Profiles: []decision.Algorithm{p256, next}, Start: now, MaxSeconds: 60 * 86400},
			{ID: "upcoming", Operation: decision.Rekey, Allow: true, Generation: "predecessor", Profiles: []decision.Algorithm{p256, next}, Start: now.Add(24 * time.Hour), MaxSeconds: 10 * 86400},
		}}
		for _, group := range []string{"default", "response"} {
			apply(call(request{Action: "policy.set", Group: group, Policy: &policy, Reason: "Prepare independent windows"}))
		}
		remove := request{Action: "policy.remove-profile", Groups: []string{"default", "response"}, Algorithm: "ECDSA-P256", Reason: "Retire subject profile"}
		invalid := remove
		invalid.Groups = []string{"default", "missing"}
		operator.call(t, http.MethodPost, path, invalid, http.StatusConflict)
		bulk := call(remove)
		require.NotNil(t, bulk.Before)
		require.Len(t, bulk.Before.Groups, 2)
		require.Len(t, bulk.Groups, 2)
		for i, g := range bulk.Groups {
			require.Equal(t, policy.Windows, bulk.Before.Groups[i].Policy.Windows)
			require.Equal(t, uint64(2), g.Policy.Version)
			require.Equal(t, policy.Windows[0], g.Policy.Windows[0])
			for j := 1; j <= 2; j++ {
				want := policy.Windows[j]
				want.Profiles = []decision.Algorithm{next}
				require.Equal(t, want, g.Policy.Windows[j])
			}
		}
		apply(bulk)
		for _, g := range bulk.Groups {
			current := call(request{Action: "policy.show", Group: g.Name})
			require.Equal(t, g.Policy, current.Groups[0].Policy)
		}
	}})
}
