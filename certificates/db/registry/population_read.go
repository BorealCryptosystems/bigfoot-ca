// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

// PopulationReview returns the exact contents bound by an immutable plan.
// A proposal or approval alone is never evidence of activation.
type PopulationReview struct {
	Plan          PopulationPlan
	Before, After PopulationCatalog
	Approved      *PopulationApproval
	Activated     *PopulationActivation
	Moves         []GroupMove
	More          bool
}

func (s *Store) PopulationReview(ctx context.Context, ref Digest, offset, limit int) (PopulationReview, error) {
	var v PopulationReview
	if ctx == nil || !present(ref) || offset < 0 || limit < 1 || limit > 1000 {
		return v, ErrInvalid
	}
	err := s.run(false, func(tx transaction) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		idx := s.config.index
		p, err := read[PopulationPlan](tx, idx("group-plan", ref[:]))
		if err != nil {
			return err
		}
		if p.Fingerprint() != ref {
			return ErrStore
		}
		v.Plan = p
		v.After, err = s.catalogAt(tx, ref)
		if err != nil {
			return err
		}
		if !present(p.Base.Digest) {
			v.Before, err = s.initialGroups(tx, p.Issuers)
			if err != nil {
				return err
			}
		}
		if present(p.Base.Digest) {
			v.Before, err = s.catalogAt(tx, p.Base.Digest)
			if err != nil {
				return err
			}
		}
		a, err := read[PopulationApproval](tx, idx("group-approved", ref[:]))
		if err == nil {
			if a.Fingerprint != ref || a.At.Before(p.At) || !groupText(a.Actor) {
				return ErrStore
			}
			v.Approved = &a
		} else if err != ErrMissing {
			return err
		}
		done, err := read[PopulationActivation](tx, idx("group-activated", ref[:]))
		if err == nil {
			if v.Approved == nil || done.Approved != a || done.Revision.Digest != ref || done.Revision.Number != p.Base.Number+1 || done.At.Before(a.At) {
				return ErrStore
			}
			v.Activated = &done
		} else if err != ErrMissing {
			return err
		}
		if p.Count == 0 {
			return nil
		}
		var n uint64
		_, err = s.visitMovementPage(ctx, tx, p.MovementRoot, func(move GroupMove) error {
			if n >= uint64(offset) {
				if len(v.Moves) < limit {
					v.Moves = append(v.Moves, move)
				} else {
					v.More = true
				}
			}
			n++
			return ctx.Err()
		})
		if err == nil && n != p.Count {
			return ErrStore
		}
		return err
	})
	if err != nil {
		return PopulationReview{}, err
	}
	return v, nil
}

// PopulationHistory reads only committed movement events, in revision order.
// A plan listing instead includes unapproved and stale drafts in digest order.
func (s *Store) PopulationHistory(ctx context.Context, base PopulationRevision, plans bool, group uuid.UUID, fp Digest, offset, limit int) ([]PopulationPlan, []GroupMove, bool, error) {
	if ctx == nil || offset < 0 || limit < 1 || limit > 1000 {
		return nil, nil, false, ErrInvalid
	}
	var records []PopulationPlan
	var moves []GroupMove
	full := errors.New("end of history page")
	err := s.run(false, func(tx transaction) error {
		head, err := s.populationHead(tx)
		if err != nil {
			return err
		}
		if head != base {
			return ErrConflict
		}
		if plans {
			return tx.walkPrefix(s.config.index("group-plan"), func(k, raw []byte) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				parts, err := decode(k, 4)
				if err != nil || len(parts[3]) != 32 {
					return ErrStore
				}
				if offset > 0 {
					offset--
					return nil
				}
				if len(records) == limit {
					return full
				}
				p, err := s.populationPlan(tx, Digest(parts[3]))
				if err != nil {
					return err
				}
				records = append(records, p)
				return nil
			})
		}
		for i := uint64(1); i <= head.Number; i++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			ref, err := read[Digest](tx, s.config.index("group-version", number(i)))
			if err != nil {
				return err
			}
			p, err := s.populationPlan(tx, ref)
			if err != nil || p.Base.Number+1 != i {
				return ErrStore
			}
			if p.Count == 0 {
				continue
			}
			included := false
			_, err = s.visitMovementPage(ctx, tx, p.MovementRoot, func(m GroupMove) error {
				if validID(group) && m.From != group && m.To != group || present(fp) && m.Fingerprint != fp {
					return nil
				}
				if offset > 0 {
					offset--
					return nil
				}
				if len(moves) >= limit {
					return full
				}
				if !included {
					records = append(records, p)
					included = true
				}
				moves = append(moves, m)
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, full) {
		return records, moves, true, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	return records, moves, false, nil
}

// A sealed snapshot must never bless missing catalog pages or a movement
// whose manifest cannot be verified. Reconstruct the effective membership
// from the immutable issuance evidence and the ordered movement history.
func (s *Store) verifyGroupSnapshot(ctx context.Context, tx transaction) error {
	head, c, err := s.currentGroups(tx)
	if err != nil {
		return err
	}
	if !present(head.Digest) {
		return nil
	}
	var prior PopulationRevision
	var previousMovement Digest
	for i := uint64(1); i <= head.Number; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		ref, err := read[Digest](tx, s.config.index("group-version", number(i)))
		if err != nil {
			return ErrStore
		}
		plan, err := s.populationPlan(tx, ref)
		if err != nil || plan.Base != prior || plan.PreviousMovement != previousMovement {
			return ErrStore
		}
		if _, err := s.catalogAt(tx, ref); err != nil {
			return err
		}
		prior = PopulationRevision{Number: i, Digest: ref}
		done, err := read[PopulationActivation](tx, s.config.index("group-activated", ref[:]))
		if err != nil || done.Revision != prior || done.Approved.Fingerprint != ref {
			return ErrStore
		}
		approved, err := read[PopulationApproval](tx, s.config.index("group-approved", ref[:]))
		if err != nil || approved != done.Approved {
			return ErrStore
		}
		if plan.Count != 0 {
			previousMovement = ref
			var count uint64
			_, err = s.visitMovementPage(ctx, tx, plan.MovementRoot, func(m GroupMove) error {
				id, err := read[uuid.UUID](tx, s.config.index("issued-der", m.Fingerprint[:]))
				if err != nil {
					return ErrStore
				}
				old, err := s.memberAt(tx, id, plan.Base.Digest)
				if err != nil || old.Current != m.From || old.Origin != m.Origin || publicHash(old) != m.Facts {
					return ErrStore
				}
				count++
				return ctx.Err()
			})
			if err != nil || count != plan.Count {
				return ErrStore
			}
		}
	}
	_, expected, err := s.memberSnapshot(ctx, tx, head)
	if err != nil {
		return err
	}
	var n uint64
	err = s.walkMembers(ctx, tx, head, Digest{}, func(m CertificateMembership) error {
		n++
		if m.Historical {
			return nil
		}
		if _, err := c.group(m.Current); err != nil {
			return ErrStore
		}
		return nil
	})
	if err != nil {
		return err
	}
	if n != expected {
		return ErrStore
	}
	return nil
}
