// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// ACMEAdminSetting describes the effective provisioner setting. A revision
// preview cannot edit the separately versioned ACME account policy.
type ACMEAdminSetting struct {
	Provisioner                 string `json:"provisioner"`
	Revision                    string `json:"revision"`
	ReplacementIdentifierPolicy string `json:"replacementIdentifierPolicy"`
}

// RenewalChange is keyed by the complete policy scope. Missing and zero
// are distinct. A missing side denotes creation or removal of a row.
type RenewalChange struct {
	Scope           decision.Scope `json:"scope"`
	Previous        *int64         `json:"previousRenewGraceSeconds"`
	Proposed        *int64         `json:"renewGraceSeconds"`
	PreviousOverlap bool           `json:"previousAllowOverlap"`
	ProposedOverlap bool           `json:"allowOverlap"`
}

func (a *Authority) projectEnrollment(view *RevisionView, snap *issuerSnapshot, proposed map[decision.Scope]decision.Policy, preview bool) error {
	a.adminMutex.RLock()
	defer a.adminMutex.RUnlock()
	if a.provisioners == nil || a.issuerRuntime.snapshot() != snap {
		return registry.ErrConflict
	}
	view.ACME = []ACMEAdminSetting{}
	cursor := ""
	for total := 0; ; {
		entries, next := a.provisioners.Find(cursor, provisioner.DefaultProvisionersMax)
		total += len(entries)
		if total > registry.MaxPlanBindings || next != "" && (len(entries) == 0 || next == cursor) {
			return registry.ErrInvalid
		}
		for _, p := range entries {
			ac, ok := p.(*provisioner.ACME)
			if !ok {
				continue
			}
			mode := ac.ReplacementIdentifierPolicy
			if mode == "" {
				mode = "exact"
			}
			if mode != "exact" && mode != "overlap" {
				return registry.ErrInvalid
			}
			view.ACME = append(view.ACME, ACMEAdminSetting{Provisioner: ac.GetID(), Revision: cachedProfileRevision(ac), ReplacementIdentifierPolicy: mode})
			// Preview diagnostics concern new orders under the proposed bindings.
			// Already accepted orders retain their own assignment and policy.
			if preview {
				view.ACMEProfileWarnings = append(view.ACMEProfileWarnings, acmeProfileWarnings(ac, view, proposed)...)
			}
		}
		if next == "" {
			break
		}
		cursor = next
	}
	seen := make(map[decision.Scope]bool)
	// Preserve the proposal order, followed by removed scopes in old order.
	for _, rows := range [][]decision.Policy{view.Policies, snap.publicRows} {
		for _, row := range rows {
			key := row.Scope
			old, had := snap.certificates[key]
			next, has := proposed[key]
			if seen[key] || !had && !has {
				continue
			}
			seen[key] = true
			delta := RenewalChange{Scope: key, PreviousOverlap: old.AllowOverlap, ProposedOverlap: next.AllowOverlap}
			if had {
				delta.Previous = &old.GraceSeconds
			}
			if has {
				delta.Proposed = &next.GraceSeconds
			}
			view.Renewal = append(view.Renewal, delta)
		}
	}
	return nil
}
