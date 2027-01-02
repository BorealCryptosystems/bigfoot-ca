// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"slices"
	"time"

	"github.com/google/uuid"
)

// EffectState describes durable knowledge. A commitment without a verified
// result is uncertain even if the producer might still be in flight.
type EffectState string

const (
	EffectReserved  EffectState = "reserved"
	EffectUncertain EffectState = "uncertain"
	EffectIssued    EffectState = "issued"
	EffectRejected  EffectState = "rejected"
)

// DeliveryState is independent of the historical effect. Recorded means
// released to the authorized adapter, not acknowledged by the remote peer.
// An issued effect starts pending. Suspension permanently prohibits release
// without changing the historical issuance or destroying its receipt.
type DeliveryState string

const (
	DeliveryPending   DeliveryState = ""
	DeliverySuspended DeliveryState = "suspended"
	DeliveryRecorded  DeliveryState = "released"
)

// Observation contains no DER, credentials or transferable signing grant.
type Observation struct {
	State          EffectState
	Delivery       DeliveryState
	Commitment     Digest
	Fingerprint    Digest
	Version        uint64
	Incident       CompromiseRef
	IncidentDomain uuid.UUID
	// ResultObservedAt is the store clock sampled after validation of the
	// signed result, committed atomically with its receipt. It is an upper
	// bound on completion, not the engagement time or certificate NotBefore.
	// Zero means no timestamp was retained; it proves no completion deadline.
	ResultObservedAt time.Time `json:",omitzero"`
}

type effectRecord struct {
	Observation
	GroupDecisions *PopulationDecisions `json:",omitempty"`
	Plan           intent
	At             time.Time
	Dispatched     bool
	Recovery       Digest
}

func (s *Store) effect(tx transaction, v Reservation) (effectRecord, error) {
	var zero effectRecord
	idx := s.config.index
	e, err := read[effectRecord](tx, idx("effect", v.ID[:]))
	if err == ErrMissing {
		if requireAbsent(tx, idx("effect-step", v.ID[:], number(1))) != nil {
			return zero, ErrStore
		}
		if err := requireAbsent(tx, idx("receipt", v.ID[:])); err != nil {
			return zero, err
		}
		return effectRecord{Observation: Observation{State: EffectReserved}}, nil
	}
	if err != nil || e.Plan.ID != v.ID || e.Plan.Domain != s.config.Site.Domain || e.Plan.Request != publicHash(v) ||
		e.At.IsZero() || !validCounter(e.Version) || !present(e.Commitment) || e.Commitment != publicHash(e.Plan) {
		return zero, ErrStore
	}
	mark, err := read[Digest](tx, idx("effect-step", v.ID[:], number(e.Version)))
	if err != nil || mark != publicHash(e) || requireAbsent(tx, idx("effect-step", v.ID[:], number(e.Version+1))) != nil {
		return zero, ErrStore
	}
	switch e.State {
	case EffectIssued:
		if !e.ResultObservedAt.IsZero() && e.ResultObservedAt.Before(e.At) {
			return zero, ErrStore
		}
		if e.Delivery != DeliveryPending && e.Delivery != DeliveryRecorded && e.Delivery != DeliverySuspended {
			return zero, ErrStore
		}
		r, err := s.result(tx, v.ID)
		if err != nil || r.Fingerprint != e.Fingerprint {
			return zero, ErrStore
		}
	case EffectUncertain, EffectRejected:
		if !e.ResultObservedAt.IsZero() || e.Delivery != "" || present(e.Fingerprint) || requireAbsent(tx, idx("receipt", v.ID[:])) != nil {
			return zero, ErrStore
		}
	default:
		return zero, ErrStore
	}
	return e, nil
}

func (s *Store) saveEffect(tx transaction, e effectRecord) error {
	if err := s.transitionOutstanding(tx, e); err != nil {
		return err
	}
	idx := s.config.index
	e.Version++
	if !validCounter(e.Version) {
		return ErrConflict
	}
	hash := publicHash(e)
	if !present(hash) {
		return ErrInvalid
	}
	if err := insert(tx, idx("effect-step", e.Plan.ID[:], number(e.Version)), hash); err != nil {
		return err
	}
	if err := insert(tx, idx("effect-audit", e.Plan.ID[:], number(e.Version)), e); err != nil {
		return err
	}
	return write(tx, idx("effect", e.Plan.ID[:]), e)
}

// Observe is a local, authenticated adapter's read-only operation. Unknown
// IDs return ErrMissing, which is never evidence that no effect occurred.
func (g *Guard) Observe(s *Store, id uuid.UUID) (Observation, error) {
	e, _, err := g.lookup(s, id)
	if err != nil {
		return Observation{}, err
	}
	return e.Observation, nil
}

func (g *Guard) lookup(s *Store, id uuid.UUID) (effectRecord, Reservation, error) {
	return g.lookupEffect(s, id, nil)
}

// When a principal is supplied, check ownership before reading protected
// effect details. A foreign caller cannot observe even a damaged receipt.
func (g *Guard) lookupEffect(s *Store, id uuid.UUID, principal *Digest) (effectRecord, Reservation, error) {
	var e effectRecord
	var v Reservation
	if g == nil || s == nil || s.effects.Load() != g || !validID(id) {
		return e, v, ErrInvalid
	}
	err := s.run(false, func(tx transaction) error {
		if err := g.checkDomains(s, tx); err != nil {
			if err == ErrMissing {
				return ErrStore
			}
			return err
		}
		var err error
		v, err = s.reservation(tx, id)
		if err != nil {
			return err
		}
		if principal != nil && v.Request.Principal != *principal {
			return ErrMissing
		}
		e, err = s.effect(tx, v)
		return err
	})
	return e, v, err
}

// engage is the sole winner election. A crash after this transaction never
// recreates an invocation right. The dispatch mark is deliberately distinct:
// a lost process before this mark is positive proof of non-departure.
func (g *Guard) engage(ctx context.Context, f Footprint) (*ticket, error) {
	if g == nil || f.owner != g || f.store == nil {
		return nil, ErrInvalid
	}
	t, err := g.acquire(ctx, slices.Clone(f.plan.Claims), false)
	if err != nil {
		return nil, err
	}
	if err = g.Revalidate(f); err == nil {
		s := f.store
		err = s.decision(ctx, func(tx transaction) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := f.local(tx); err != nil {
				return err
			}
			prior, err := s.effect(tx, f.reserved)
			if err != nil {
				return err
			}
			if prior.State != EffectReserved {
				return ErrConflict
			}
			e := effectRecord{
				Plan:        f.plan,
				At:          s.now().UTC(),
				Observation: Observation{State: EffectUncertain, Commitment: publicHash(f.plan)},
			}
			if err := f.reserveConflicts(tx); err != nil {
				return err
			}
			return s.saveEffect(tx, e)
		})
	}
	if err != nil {
		g.release(t)
		return nil, err
	}
	g.signing(t)
	return t, nil
}

// A replacement entitlement and original intent are durable exclusive
// resources. Other uses of an issuer or provider remain independent.
func (f Footprint) reserveConflicts(tx transaction) error {
	r := f.reserved.Request
	if r.Previous != uuid.Nil && r.Protocol == ACME {
		return insert(tx, f.store.config.index("effect-replaces", r.Previous[:]), f.plan.ID)
	}
	return nil
}

func (f Footprint) dispatch(ctx context.Context) error {
	s := f.store
	return s.decision(ctx, func(tx transaction) error {
		if validID(f.reserved.Request.Assignment.Group) {
			f.issuedDecisions = &PopulationDecisions{Revision: f.reserved.Request.Assignment.GroupRevision}
		}
		// Engagement reserves an effect, not an enduring authorization.
		// Recheck the current facts in the transaction that permits dispatch.
		if err := f.local(tx); err != nil {
			return err
		}
		e, err := s.effect(tx, f.reserved)
		if err != nil {
			return err
		}
		if e.State != EffectUncertain || e.Dispatched || e.Commitment != publicHash(f.plan) {
			return ErrConflict
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		e.Dispatched = true
		e.GroupDecisions = f.issuedDecisions
		return s.saveEffect(tx, e)
	})
}

// Commit invokes the already authorized signer once and only after durable
// engagement. The callback returns the exact signed leaf. No storage lock
// spans this call. Returned metadata excludes DER, even after success.
// Cancellation after dispatch never authorizes a retry.
func (g *Guard) Commit(ctx context.Context, f Footprint, sign func() ([]byte, error)) (Result, error) {
	if sign == nil {
		return Result{}, ErrInvalid
	}
	t, err := g.engage(ctx, f)
	if err != nil {
		return Result{}, err
	}
	defer g.release(t)
	if f.reserved.Request.Protocol == RA {
		if err = racut.Check(ctx, racut.Committed); err != nil {
			return Result{}, err
		}
	}
	if err = f.dispatch(ctx); err != nil {
		return Result{}, err
	}
	if ctx.Err() != nil {
		return Result{}, ErrUncertain
	}
	der, err := sign()
	if err != nil {
		return Result{}, ErrUncertain
	}
	if f.reserved.Request.Protocol == RA {
		if err = racut.Check(ctx, racut.Signed); err != nil {
			return Result{}, ErrUncertain
		}
	}
	result, err := f.finish(der)
	if err != nil {
		return Result{}, err
	}
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	return result, nil
}

func (f Footprint) finish(der []byte) (Result, error) {
	result, err := f.finishCurrent(der)
	if err != nil && f.owner.shared {
		if proofErr := f.retainLateResult(der); proofErr != nil {
			return Result{}, errors.Join(err, proofErr)
		}
	}
	return result, err
}

func (f Footprint) finishCurrent(der []byte) (Result, error) {
	s := f.store
	e, _, err := f.owner.lookup(s, f.plan.ID)
	if err != nil || !e.Dispatched || e.State != EffectUncertain || e.Commitment != publicHash(f.plan) {
		return Result{}, ErrUncertain
	}
	if err := verifyResult(f.reserved.Request, f.chain, der, e.At); err != nil {
		return Result{}, ErrUncertain
	}
	err = s.decision(context.Background(), func(tx transaction) error {
		current, err := s.effect(tx, f.reserved)
		if err != nil || current.Version != e.Version || current.Commitment != e.Commitment {
			return ErrConflict
		}
		return s.acceptResult(tx, e, der)
	})
	if err != nil {
		return Result{}, ErrUncertain
	}
	return Result{ID: e.Plan.ID, Fingerprint: sha256.Sum256(der)}, nil
}

func (s *Store) acceptResult(tx transaction, e effectRecord, der []byte) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ErrInvalid
	}
	profile, err := certificateProfile(cert)
	if err != nil || profile != e.Plan.Subject {
		return ErrConflict
	}
	observed := s.now().UTC()
	if observed.IsZero() || observed.Before(e.At) {
		return ErrConflict
	}
	if err := s.saveReceipt(tx, e.Plan.ID, der); err != nil {
		return err
	}
	e.State = EffectIssued
	e.ResultObservedAt = observed
	e.Fingerprint = sha256.Sum256(der)
	return s.saveEffect(tx, e)
}

// Reject proves cancellation before commitment. The original serial and
// intent remain consumed. reason is a non-secret, attributable refusal digest.
func (g *Guard) Reject(ctx context.Context, f Footprint, reason Digest) error {
	if g == nil || f.owner != g || f.store == nil || !present(reason) {
		return ErrInvalid
	}
	t, err := g.acquire(ctx, f.plan.Claims, false)
	if err != nil {
		return err
	}
	defer g.release(t)
	s := f.store
	return s.run(true, func(tx transaction) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rev, _, err := s.active(tx)
		if err != nil {
			return err
		}
		for _, version := range f.plan.Versions {
			if version.Domain == s.config.Site.Domain && version.Revision != rev {
				return ErrConflict
			}
		}
		prior, err := s.effect(tx, f.reserved)
		if err != nil || prior.State != EffectReserved {
			return ErrConflict
		}
		e := effectRecord{
			Plan: f.plan, At: s.now().UTC(), Recovery: reason,
			Observation: Observation{Commitment: publicHash(f.plan)},
		}
		return s.rejectEffect(tx, e, f.reserved)
	})
}

func (s *Store) rejectEffect(tx transaction, e effectRecord, v Reservation) error {
	o, err := s.obligations(tx, v.Request.Path.Generation)
	if err != nil {
		return err
	}
	o.Rejected++
	if err = s.saveObligations(tx, o); err != nil {
		return err
	}
	e.State = EffectRejected
	return s.saveEffect(tx, e)
}
