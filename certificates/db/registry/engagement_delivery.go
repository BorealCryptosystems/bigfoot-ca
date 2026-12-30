// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/x509"

	"github.com/google/uuid"
)

// Deliver rechecks the original authorized principal and current prohibitions
// under the same conflict guard used by declarations. It returns no bytes
// until the distinct release record is durable. The protocol adapter must
// authenticate read access independently of any issuance mandate.
func (g *Guard) Deliver(ctx context.Context, s *Store, id uuid.UUID, principal Digest) (Result, error) {
	return g.accessDelivery(ctx, s, id, principal, deliveryRecord)
}

// CheckDelivery checks current release prohibitions without releasing bytes or
// recording or suspending delivery. It is a point-in-time diagnostic, not a
// capability for a later release; Deliver must still recheck the same guards.
func (g *Guard) CheckDelivery(ctx context.Context, s *Store, id uuid.UUID, principal Digest) error {
	_, err := g.accessDelivery(ctx, s, id, principal, deliveryCheckOnly)
	return err
}

type deliveryMode uint8

const (
	deliveryCheckOnly deliveryMode = iota
	deliveryRecord
)

func (g *Guard) accessDelivery(ctx context.Context, s *Store, id uuid.UUID, principal Digest, mode deliveryMode) (Result, error) {
	if !present(principal) {
		return Result{}, ErrMissing
	}
	e, v, err := g.lookupEffect(s, id, &principal)
	if err != nil {
		return Result{}, err
	}
	result, err := g.deliverKnown(ctx, s, e, v, mode)
	if err == ErrMissing {
		// The reservation exists. A missing dependency is a store failure.
		return Result{}, ErrStore
	}
	return result, err
}

func (g *Guard) deliverKnown(ctx context.Context, s *Store, e effectRecord, v Reservation, mode deliveryMode) (Result, error) {
	id := v.ID
	if e.State != EffectIssued || e.Delivery == DeliverySuspended {
		return Result{}, ErrConflict
	}
	head, err := s.CurrentRevision()
	if err != nil {
		return Result{}, err
	}
	f, err := g.describe(s, id, head, e.Plan.Binding, true)
	if err != nil {
		if err == ErrConflict && mode == deliveryRecord {
			return Result{}, s.suspend(e, v, CompromiseRef{}, uuid.Nil)
		}
		return Result{}, err
	}
	t, err := g.acquire(ctx, f.plan.Claims, false)
	if err != nil {
		return Result{}, err
	}
	defer g.release(t)
	err = g.Revalidate(f)
	if err != nil {
		if err != ErrConflict || mode == deliveryCheckOnly {
			return Result{}, err
		}
		ref, domain, err := f.incident()
		if err != nil {
			return Result{}, err
		}
		return Result{}, s.suspend(e, v, ref, domain)
	}
	var result Result
	decide := func(tx transaction) error {
		result = Result{}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := f.local(tx); err != nil {
			return err
		}
		current, err := s.effect(tx, v)
		if err != nil {
			return err
		}
		// Another observer may already have recorded this same immutable
		// result. Revalidate current prohibitions above, but do not turn
		// that completed release into a spurious version conflict.
		if current.State != EffectIssued || current.Delivery == DeliverySuspended ||
			current.Version != e.Version && current.Delivery != DeliveryRecorded {
			return ErrConflict
		}
		result, err = s.result(tx, id)
		if err != nil {
			return err
		}
		leaf, err := x509.ParseCertificate(result.Leaf)
		if err != nil {
			return ErrStore
		}
		now := s.now().UTC()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return ErrConflict
		}
		if current.Delivery == DeliveryRecorded || mode == deliveryCheckOnly {
			return nil
		}
		current.Delivery = DeliveryRecorded
		return s.saveEffect(tx, current)
	}
	if mode == deliveryRecord {
		err = s.decision(ctx, decide)
	} else {
		err = s.run(false, decide)
	}
	if err != nil {
		if err == ErrConflict && mode == deliveryRecord {
			return Result{}, s.suspend(e, v, CompromiseRef{}, uuid.Nil)
		}
		return Result{}, err
	}
	return result, nil
}

func (s *Store) suspend(e effectRecord, v Reservation, ref CompromiseRef, domain uuid.UUID) error {
	err := s.run(true, func(tx transaction) error {
		current, err := s.effect(tx, v)
		if err != nil {
			return err
		}
		if current.State != EffectIssued || current.Version != e.Version {
			return ErrConflict
		}
		if current.Delivery == DeliverySuspended {
			return nil
		}
		if !ref.valid() {
			terminal, err := s.terminalRefusal(tx, v)
			if err != nil || !terminal {
				return err
			}
		}
		current.Delivery = DeliverySuspended
		if ref.valid() {
			current.Incident = ref
			current.IncidentDomain = domain
		}
		return s.saveEffect(tx, current)
	})
	if err != nil {
		return err
	}
	return ErrConflict
}

// A temporary conflict, including a release before NotBefore, must not
// permanently withhold an issued credential. In the absence of an identified
// key incident, require a durable revocation or confirmed expiry.
func (s *Store) terminalRefusal(tx transaction, v Reservation) (bool, error) {
	if err := s.checkRecordedRevocation(tx, v.Request.Path); err != nil {
		if err == ErrConflict {
			return true, nil
		}
		return false, err
	}
	if err := s.checkEffectRevocation(tx, v); err != nil {
		if err == ErrConflict {
			return true, nil
		}
		return false, err
	}
	r, err := s.result(tx, v.ID)
	if err != nil {
		return false, err
	}
	leaf, err := x509.ParseCertificate(r.Leaf)
	if err != nil {
		return false, ErrStore
	}
	return s.now().UTC().After(leaf.NotAfter), nil
}

func (f Footprint) incident() (CompromiseRef, uuid.UUID, error) {
	var ref CompromiseRef
	for _, peer := range f.owner.stores {
		err := peer.run(false, func(tx transaction) error {
			for _, key := range f.keys {
				for _, part := range guardParts(key) {
					guard, err := peer.guard(tx, part)
					if err != nil {
						return err
					}
					if guard.Version > 0 {
						ref = guard.Last
						return nil
					}
				}
			}
			return nil
		})
		if err != nil {
			return CompromiseRef{}, uuid.Nil, err
		}
		if ref.valid() {
			return ref, peer.config.Site.Domain, nil
		}
	}
	return CompromiseRef{}, uuid.Nil, nil
}
