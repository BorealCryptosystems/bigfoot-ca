// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"slices"
)

// Request carries the provisioner by digest. Resolve exactly one row and
// compare its original text with the stored routing decision. Ambiguity is
// an integrity failure, never a reason to use the first available row.
func (p Proposal) requestBinding(r Request) (IssuerBinding, error) {
	var name string
	for _, b := range p.Spec.Bindings {
		if b.Protocol == r.Protocol && sha256.Sum256([]byte(b.Provisioner)) == r.Provisioner {
			if name != "" && name != b.Provisioner {
				return IssuerBinding{}, ErrConflict
			}
			name = b.Provisioner
		}
	}
	row, err := p.binding(r.Protocol, name, r.Principal)
	if err != nil || row.EffectivePopulation() != r.Assignment.EffectivePopulation() {
		return IssuerBinding{}, ErrConflict
	}
	return row, nil
}

// checkAssignment validates both times: the exact initial proposal must
// really have been active, and the current generation must still be usable.
// The immutable ACME order is checked by its authenticated adapter. Moving
// the fixed target affects new orders, never the recorded owner of an old
// one. The initial AND current rights must still allow the final effect.
func (s *Store) checkAssignment(tx transaction, head Revision, current Proposal, r Request) error {
	a := r.Assignment
	if !present(head.Candidate) {
		if a != (Assignment{}) {
			return ErrConflict
		}
		return nil
	}
	if !a.Valid() || a.Authority != s.AuthorityID() || a.Epoch != s.Epoch() || a.Revision.Number > head.Number || a.Path != r.Path {
		return ErrConflict
	}
	v := current.issuer(r.Path.Generation)
	if v.Path != r.Path || !usableForBinding(v.State) {
		return ErrConflict
	}
	row, err := current.requestBinding(r)
	if err != nil {
		return err
	}
	successor := r.Protocol == Native && validID(r.Previous) && (r.Operation == Renew || r.Operation == Rekey)
	if !successor {
		if !validID(row.Fixed) && !slices.Contains(row.Allowed, r.Path.Generation) {
			return ErrConflict
		}
		if validID(row.Fixed) && row.Fixed != r.Path.Generation && r.Protocol != ACME {
			return ErrConflict
		}
	}
	initial := current
	if a.Revision != head {
		if a.Revision.Number == head.Number {
			return ErrConflict
		}
		ref, err := read[Digest](tx, s.config.index("activation", number(a.Revision.Number)))
		if err != nil || ref != a.Revision.Candidate {
			return ErrConflict
		}
		initial, err = s.proposal(tx, ref)
		if err != nil {
			return err
		}
	}
	if initial.Expected+1 != a.Revision.Number || initial.Policy != a.Policy || initial.Epoch > a.Epoch {
		return ErrConflict
	}
	if _, err := s.activationRecord(tx, a.Revision); err != nil {
		return err
	}
	key := routingKey{Protocol: r.Protocol, Provisioner: row.Provisioner, Principal: r.Principal}
	if r.Protocol != ACME {
		saved, found, err := s.route(tx, r.Protocol, r.Intent, r.Principal)
		if err != nil {
			return err
		}
		key = saved.Request
		if r.Protocol == Native {
			if r.Operation == Issue {
				if validID(key.Previous) || validID(r.Previous) || key.Operation != "" {
					return ErrConflict
				}
			} else if key.Previous != r.Previous || key.Operation != r.Operation || key.Explicit != r.Path.Generation && !validID(a.Group) {
				return ErrConflict
			}
		}
		if !found || saved.Assignment != a || key.Provisioner != row.Provisioner || key.RequestHash != r.RequestHash || key.CSRHash != r.CSRHash {
			return ErrConflict
		}
	}
	originalBinding, err := initial.binding(key.Protocol, key.Provisioner, key.Principal)
	if err != nil || originalBinding.EffectivePopulation() != a.EffectivePopulation() {
		return ErrConflict
	}
	if !validID(a.Group) {
		original, err := key.resolve(initial)
		if err != nil || original.Path != r.Path || key.GroupName != "" {
			return ErrConflict
		}
	} else {
		// The route, stored by the guard, fixes both the predecessor's
		// generation and the separate policy-selected signing generation.
		// A change must be permitted by both issuer bindings. The group
		// authorization itself is evaluated again by the signing guard.
		if !successor || key.Explicit != r.Path.Generation {
			for _, binding := range []IssuerBinding{originalBinding, row} {
				if validID(binding.Fixed) {
					if binding.Fixed != r.Path.Generation && (r.Protocol != ACME || binding.Fixed == originalBinding.Fixed) {
						return ErrConflict
					}
				} else if !slices.Contains(binding.Allowed, r.Path.Generation) {
					return ErrConflict
				}
			}
		}
		if !successor && validID(key.Explicit) && key.Explicit != r.Path.Generation {
			return ErrConflict
		}
		if r.Protocol == ACME {
			catalog, err := s.catalogAt(tx, a.GroupRevision)
			if err != nil {
				return err
			}
			def := DefaultGroupID(a.Authority)
			var group CertificateGroup
			if validID(r.Previous) {
				group, err = s.acmeReplacementGroup(tx, catalog, a.GroupRevision, r.Previous, r.Account, r.Provisioner)
			} else {
				group, err = catalog.group(def)
			}
			if err != nil || group.ID != a.Group || group.State == GroupArchived || r.Principal != r.Account {
				return ErrConflict
			}
			// Existing members retain lifecycle controls. A replacement
			// classified as fresh issuance also needs admission rights.
			if r.Operation == Issue && !group.permits(originalBinding, def) {
				return ErrConflict
			}
		}
	}
	// Selection and lifecycle conflicts apply independently of a live
	// signer. Only an otherwise eligible request needs an attached guard.
	if s.effects.Load() == nil {
		return ErrClosed
	}
	return nil
}
