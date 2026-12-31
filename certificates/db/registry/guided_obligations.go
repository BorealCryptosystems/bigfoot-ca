// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// PlanObligation reports observations from the registry only. It grants
// neither retirement nor permission to remove the corresponding trust anchor.
type PlanObligation struct {
	Generation   uuid.UUID  `json:"generation"`
	Outstanding  uint64     `json:"outstanding"`
	Issued       uint64     `json:"issued"`
	LastExpiry   *time.Time `json:"lastExpiry,omitempty"`
	LocalClosure string     `json:"localClosure"`
}

// PlanObligations is an advisory reading. The activation transaction must
// independently check the current obligations at its own decision time.
func (s *Store) PlanObligations(spec RevisionSpec, at time.Time) ([]PlanObligation, error) {
	if at.IsZero() || ValidateRevisionSpec(spec) != nil {
		return nil, ErrInvalid
	}
	var result []PlanObligation
	err := s.run(false, func(tx transaction) error {
		result = make([]PlanObligation, 0, len(spec.Issuers))
		for _, issuer := range spec.Issuers {
			id := issuer.Path.Generation
			o, err := s.obligations(tx, id)
			if err != nil {
				return err
			}
			row := PlanObligation{Generation: id, Outstanding: o.Reserved - o.Fulfilled - o.Rejected, Issued: o.Fulfilled}
			if !o.LastExpiry.IsZero() {
				row.LastExpiry = &o.LastExpiry
			}
			switch {
			case issuer.State == decision.Retired:
				row.LocalClosure = "retired"
			case row.Outstanding != 0:
				row.LocalClosure = "pending-reservations"
			case o.Fulfilled != 0 && !at.After(o.LastExpiry):
				row.LocalClosure = "unexpired-certificates"
			case issuer.State != decision.RevocationOnly:
				row.LocalClosure = "requires-revocation-only"
			default:
				err = s.checkClosure(tx, id, issuer.CRLScope, at)
				if err == nil {
					row.LocalClosure = "verified"
				} else if errors.Is(err, ErrConflict) {
					row.LocalClosure = "incomplete"
				} else {
					return err
				}
			}
			result = append(result, row)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
