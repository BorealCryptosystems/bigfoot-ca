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
	e, v, err := g.lookup(s, id)
	if err != nil || !present(principal) || principal != v.Request.Principal {
		return Result{}, ErrMissing
	}
	if e.State != EffectIssued {
		return Result{}, ErrConflict
	}
	head, err := s.CurrentRevision()
	if err != nil {
		return Result{}, err
	}
	f, err := g.describe(s, id, head, e.Plan.Binding, true)
	if err != nil {
		if err == ErrConflict {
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
		if err != ErrConflict {
			return Result{}, err
		}
		ref, domain, err := f.incident()
		if err != nil {
			return Result{}, err
		}
		return Result{}, s.suspend(e, v, ref, domain)
	}
	var result Result
	err = s.run(true, func(tx transaction) error {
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
		if current.Version != e.Version || current.State != EffectIssued {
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
		if current.Delivery == DeliveryRecorded {
			return nil
		}
		current.Delivery = DeliveryRecorded
		return s.saveEffect(tx, current)
	})
	if err != nil {
		if err == ErrConflict {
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
		if current.Delivery == DeliverySuspended && (!ref.valid() || current.Incident == ref && current.IncidentDomain == domain) {
			return nil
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
