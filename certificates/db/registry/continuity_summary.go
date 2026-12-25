// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"time"

	"github.com/google/uuid"
)

// ContinuitySummary is public evidence for an authorized configuration
// reader. It contains no operator identities, client identifiers or handles.
// Until is the preflight validity bound, not a certificate expiration.
type ContinuitySummary struct {
	From                                               uuid.UUID
	Dossier, Inventory, TrialLeaf, TrialList, Evidence Digest
	Checked, Until                                     time.Time
}

// ContinuitySummary returns the immutable dossier bound to the supplied
// prepared revision or the sealed original transfer for an active issuer.
// It is not an activation permit and does not revalidate current CRL reachability.
func (s *Store) ContinuitySummary(candidate Digest, generation uuid.UUID) (ContinuitySummary, error) {
	var out ContinuitySummary
	if !present(candidate) || !validID(generation) {
		return out, ErrInvalid
	}
	err := s.run(false, func(tx transaction) error {
		p, err := s.proposal(tx, candidate)
		if err != nil {
			return err
		}
		v := p.issuer(generation)
		if v.Path.Generation != generation {
			return ErrMissing
		}
		seal, err := s.membership(tx, generation)
		ref := candidate
		switch err {
		case nil:
			ref = seal.Candidate
		case ErrMissing:
			if !validID(v.ContinuityFrom) {
				return ErrMissing
			}
		default:
			return err
		}
		rec, err := read[continuityReceipt](tx, s.config.index("continuity", generation[:], ref[:]))
		if err != nil {
			return err
		}
		if rec.Authority != s.AuthorityID() || rec.Candidate != ref || rec.Target.Generation != generation ||
			rec.Scope != v.CRLScope || !present(rec.Evidence) || !validID(rec.Source.Generation) ||
			v.ContinuityFrom != uuid.Nil && v.ContinuityFrom != rec.Source.Generation {
			return ErrStore
		}
		out = ContinuitySummary{
			From: rec.Source.Generation, Dossier: publicHash(rec), Inventory: rec.Inventory,
			TrialLeaf: rec.TrialLeaf, TrialList: rec.TrialList, Evidence: rec.Evidence, Checked: rec.Checked, Until: rec.Until,
		}
		return nil
	})
	return out, err
}
