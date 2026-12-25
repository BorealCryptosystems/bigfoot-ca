// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// EffectClass determines the independently admissible recovery evidence.
type EffectClass string

const (
	SoftwareEffect      EffectClass = "software"
	ProviderEffect      EffectClass = "provider"
	TransactionalEffect EffectClass = "append"
)

// Binding is supplied by the trusted adapter after final authorization,
// never decoded from an application request. Provider is a stable digest
// of the actual provider handle. Participants must include every domain.
// A transactional append binds both its destination and exact public DER.
type Binding struct {
	Class        EffectClass
	Provider     Digest
	Participants []uuid.UUID
	Target       uuid.UUID
	Payload      Digest
}

type stamp struct {
	Domain    uuid.UUID
	Authority uuid.UUID
	Epoch     uint64
	Revision  Revision
}

type intent struct {
	Authorization Digest
	Subject       decision.Profile
	ID            uuid.UUID
	Domain        uuid.UUID
	Request       Digest
	Binding       Binding
	Versions      []stamp
	Claims        []access
}

// Footprint is an immutable, owner-bound plan. A copied value cannot
// transfer signing rights or outlive the local store session.
type Footprint struct {
	started       time.Time
	authorization Authorization
	delivery      bool
	owner         *Guard
	store         *Store
	plan          intent
	reserved      Reservation
	chain         Chain
	parent        ParentEvidence
	keys          []identity.PublicKey
	subject       int
	expiry        time.Time
}

func publicHash(value any) Digest {
	b, err := json.Marshal(value)
	if err != nil || len(b) > maxRecord {
		return Digest{}
	}
	return sha256.Sum256(b)
}

func (g *Guard) normalize(s *Store, b Binding) (Binding, error) {
	if g == nil || s == nil || s.effects.Load() != g || !present(b.Provider) {
		return Binding{}, ErrInvalid
	}
	if len(b.Participants) != len(g.stores) {
		return Binding{}, ErrConflict
	}
	b.Participants = slices.Clone(b.Participants)
	slices.SortFunc(b.Participants, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	if !slices.Equal(b.Participants, g.domains) {
		return Binding{}, ErrConflict
	}
	switch b.Class {
	case SoftwareEffect, ProviderEffect:
		if b.Target != uuid.Nil || present(b.Payload) {
			return Binding{}, ErrInvalid
		}
	case TransactionalEffect:
		if !present(b.Payload) || b.Target == s.config.Site.Domain || !slices.Contains(g.domains, b.Target) {
			return Binding{}, ErrInvalid
		}
	default:
		return Binding{}, ErrInvalid
	}
	return b, nil
}

// Describe snapshots the authenticated reservation and exact participants.
// Callers must have already verified the protocol mandate and rendered TBS.
// A footprint is evidence for comparison, never a bearer capability.
func (g *Guard) Describe(s *Store, id uuid.UUID, expected Revision, b Binding, a Authorization) (Footprint, error) {
	b, err := g.normalize(s, b)
	if err != nil {
		return Footprint{}, err
	}
	f, err := g.describe(s, id, expected, b, false)
	if err != nil {
		return Footprint{}, err
	}
	if err = f.authorize(a); err != nil {
		return Footprint{}, err
	}
	if err = g.Revalidate(f); err != nil {
		return Footprint{}, err
	}
	return f, nil
}

func (g *Guard) describe(s *Store, id uuid.UUID, expected Revision, b Binding, delivery bool) (Footprint, error) {
	var f Footprint
	if !validID(id) || s == nil || s.effects.Load() != g {
		return f, ErrInvalid
	}
	f.delivery = delivery
	f.owner = g
	f.store = s
	f.started = s.now().UTC()
	domain := s.config.Site.Domain
	f.plan = intent{ID: id, Domain: domain, Binding: b}
	claims := make(resources)
	for _, peer := range g.stores {
		if peer.effects.Load() != g {
			return Footprint{}, ErrClosed
		}
		rev, err := peer.CurrentRevision()
		if err != nil {
			return Footprint{}, err
		}
		if peer == s && rev != expected {
			return Footprint{}, ErrConflict
		}
		c := peer.config
		f.plan.Versions = append(f.plan.Versions, stamp{
			Domain: c.Site.Domain, Authority: c.Site.Authority, Epoch: c.Epoch, Revision: rev,
		})
		claims.add(1, false, "policy", c.Site.Domain[:])
	}
	var original []byte
	err := s.run(false, func(tx transaction) error {
		var err error
		f.reserved, err = s.reservation(tx, id)
		if err != nil {
			return err
		}
		r := f.reserved.Request
		if f.reserved.Historical || !delivery && r.Revision != expected.Number {
			return ErrConflict
		}
		if validID(r.Previous) && (!delivery || r.Protocol == Native) {
			prev, err := s.reservation(tx, r.Previous)
			if err != nil {
				return err
			}
			original = prev.Request.SPKI
		}
		f.chain, err = s.chain(tx, r.Path)
		return err
	})
	if err != nil {
		return Footprint{}, err
	}
	r := f.reserved.Request
	f.plan.Request = publicHash(f.reserved)
	if !present(f.plan.Request) {
		return Footprint{}, ErrStore
	}
	if len(f.chain.DER) > 1 {
		f.parent, _, err = s.ParentStatus(r.Path)
		if err != nil {
			return Footprint{}, err
		}
	}
	// Expiry of the mandatory parent check prevents new signatures only.
	// A recorded revocation or unverifiable evidence still prevents release.
	if ok, err := s.CheckParent(r.Path, s.now()); err != nil {
		return Footprint{}, err
	} else if !ok && !delivery {
		return Footprint{}, ErrConflict
	}
	for _, der := range f.chain.DER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return Footprint{}, ErrStore
		}
		if f.expiry.IsZero() || cert.NotAfter.Before(f.expiry) {
			f.expiry = cert.NotAfter
		}
		key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return Footprint{}, ErrStore
		}
		f.keys = append(f.keys, key)
	}
	f.subject = len(f.keys)
	for _, encoded := range [][]byte{r.SPKI, original} {
		if len(encoded) == 0 {
			continue
		}
		key, err := identity.ParseSPKI(encoded)
		if err != nil {
			return Footprint{}, ErrStore
		}
		f.keys = append(f.keys, key)
	}
	for _, key := range f.keys {
		for _, part := range guardParts(key) {
			claims.key(part, false)
		}
	}
	claims.add(2, false, "generation", domain[:], r.Path.Generation[:])
	claims.add(2, false, "version", domain[:], r.Path.Version[:])
	claims.add(2, false, "path", domain[:], r.Path.Chain[:])
	claims.add(3, true, "issuance", domain[:], id[:])
	claims.add(3, true, "intent", domain[:], []byte(r.Protocol), r.Intent[:])
	claims.add(3, true, "serial", domain[:], []byte(r.Serial))
	if validID(r.Previous) {
		claims.add(3, false, "issuance", domain[:], r.Previous[:])
	}
	claims.add(4, false, "publication", domain[:], r.Publication[:])
	if !delivery {
		if b.Class == TransactionalEffect {
			claims.add(4, true, "append", b.Target[:], b.Provider[:])
		}
		claims.add(5, true, "handle", b.Provider[:])
	}
	f.plan.Claims = claims.ordered()
	return f, nil
}

func (f Footprint) checkPeer(peer *Store, tx transaction, want stamp) error {
	if err := f.owner.checkDomains(peer, tx); err != nil {
		return err
	}
	head, active, err := peer.active(tx)
	if err != nil {
		return err
	}
	if head != want.Revision || want.Epoch != peer.config.Epoch || want.Authority != peer.config.Site.Authority || want.Domain != peer.config.Site.Domain {
		return ErrConflict
	}
	if present(head.Candidate) {
		if len(active.Participants) != len(f.owner.domains) {
			return ErrConflict
		}
		for _, id := range active.Participants {
			if !slices.Contains(f.owner.domains, id) {
				return ErrConflict
			}
		}
	}
	for i, key := range f.keys {
		for _, part := range guardParts(key) {
			v, err := peer.guard(tx, part)
			if err != nil {
				return err
			}
			if v.Version != 0 && !(i > f.subject && f.reserved.Request.Protocol == ACME && f.authorization.Facts.Previous != nil && f.authorization.Facts.Previous.Key == decision.Blocked) {
				return ErrConflict
			}
			if i >= f.subject {
				if len(v.Owner) != 0 {
					return ErrConflict
				}
			} else if len(v.Owner) > 0 && !bytes.Equal(v.Owner, key.Canonical()) || len(v.Owner) == 0 && v.Count > 0 {
				return ErrConflict
			}
			if peer == f.store && (i < f.subject && len(v.Owner) == 0 || i >= f.subject && v.Count == 0) {
				return ErrStore
			}
		}
	}
	if !f.delivery {
		// One open, potentially late operation on this provider or journal
		// is enough to hold the corresponding logical resource. Its
		// original owner keeps the marker across an unclean shutdown.
		pending, err := read[uuid.UUID](tx, peer.config.index("effect-provider", f.plan.Binding.Provider[:]))
		if err == nil {
			reserved, err := peer.reservation(tx, pending)
			if err != nil {
				return ErrStore
			}
			current, err := peer.effect(tx, reserved)
			if err != nil || current.Plan.Binding.Provider != f.plan.Binding.Provider {
				return ErrStore
			}
			if current.State == EffectUncertain && (peer != f.store || pending != f.plan.ID) {
				return ErrBusy
			}
		} else if err != ErrMissing {
			return err
		}
	}
	if peer != f.store {
		return nil
	}
	r := f.reserved.Request
	if present(head.Candidate) {
		v := active.issuer(r.Path.Generation)
		if v.Path != r.Path || !usableForBinding(v.State) || !assigned(active, r) {
			return ErrConflict
		}
	}
	v, err := peer.reservation(tx, f.plan.ID)
	if err != nil || !reflect.DeepEqual(v, f.reserved) {
		return ErrStore
	}
	now, err := peer.referenceTime(f.started)
	if err != nil {
		return err
	}
	if !f.delivery {
		if err := f.permit(tx, active, now); err != nil {
			return err
		}
	}
	if now.IsZero() || now.After(f.expiry) {
		return ErrConflict
	}
	if len(f.chain.DER) > 1 {
		p, err := read[ParentEvidence](tx, peer.config.index("parent-status", r.Path.Version[:]))
		if err != nil {
			return ErrStore
		}
		if p != f.parent || p.Revoked || now.Before(p.Checked) || !f.delivery && p.MaxAgeSeconds != 0 && !p.Fresh(now) {
			return ErrConflict
		}
	}
	if err = peer.checkImportedRole(tx, r.Path.Generation); err != nil {
		return err
	}
	if err = peer.checkDNAuthority(tx, r.Path.Generation); err != nil {
		return err
	}
	if err = peer.checkPublication(tx, r, false); err != nil {
		return err
	}
	return peer.checkEffectRevocation(tx, f.reserved)
}

func (s *Store) checkEffectRevocation(tx transaction, v Reservation) error {
	r := v.Request
	for _, id := range []uuid.UUID{v.ID, r.Previous} {
		if validID(id) && (id == v.ID || r.Protocol == Native && r.Operation != Issue) {
			if _, err := s.crlDecision(tx, id); err == nil {
				return ErrConflict
			} else if err != ErrMissing {
				return err
			}
		}
	}
	return nil
}

func assigned(p Proposal, r Request) bool {
	for _, b := range p.Spec.Bindings {
		if b.Protocol == r.Protocol && sha256.Sum256([]byte(b.Provisioner)) == r.Provisioner {
			return b.Fixed == r.Path.Generation || slices.Contains(b.Allowed, r.Path.Generation)
		}
	}
	return false
}

// Revalidate is a read-only check. Commit repeats it under admission and
// tests the primary facts again in the same transaction as the journal.
func (g *Guard) Revalidate(f Footprint) error {
	if g == nil || f.owner != g || f.store == nil || len(f.plan.Versions) != len(g.stores) {
		return ErrInvalid
	}
	for i, peer := range g.stores {
		if peer.effects.Load() != g {
			return ErrClosed
		}
		if err := peer.run(false, func(tx transaction) error { return f.checkPeer(peer, tx, f.plan.Versions[i]) }); err != nil {
			return err
		}
	}
	return nil
}

func (f Footprint) local(tx transaction) error {
	for i, s := range f.owner.stores {
		if s == f.store {
			return f.checkPeer(s, tx, f.plan.Versions[i])
		}
	}
	return ErrInvalid
}
