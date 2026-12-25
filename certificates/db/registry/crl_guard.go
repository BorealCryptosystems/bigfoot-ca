// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// PublicationAuthorization is a trusted local producer's decision, never
// decoded from the wire. Provider identifies the actual shared signing
// handle. The reservation names the exact TBS, prefix, producer and term.
type PublicationAuthorization struct {
	// Candidate permits only an isolated, explicitly authorized publication
	// of a new scope before the proposal can be activated.
	Candidate   Digest
	Reservation CRLReservation
	Provider    Digest
	Facts       decision.Request
	Policy      decision.Policy
}

type publicationPlan struct {
	continuity bool
	owner      *Guard
	store      *Store
	auth       PublicationAuthorization
	hash       Digest
	start      time.Time
	issuer     IssuerSpec
	checked    checkedPath
	versions   []Revision
	scope      CRLScope
}

// A provider fence is durable across a crash in the signing call. A
// verified staged result or exclusion of the former producer releases it.
type publicationFence struct {
	Candidate Digest `json:",omitzero"`
	Owner     Path   `json:",omitzero"`
	Scope     Digest
	Term      uint64
	Number    string
}

func (s *Store) checkCRLProvider(tx transaction, provider Digest) error {
	f, err := read[publicationFence](tx, s.config.index("crl-provider", provider[:]))
	if err == ErrMissing {
		return nil
	}
	if err != nil || !validCounter(f.Term) || !validSerial(f.Number) {
		return ErrStore
	}
	if present(f.Candidate) {
		return s.checkContinuityFence(tx, f)
	}
	h, err := s.crlHead(tx, f.Scope)
	if err != nil || h.Term < f.Term || crlLess(h.Reserved, f.Number) {
		return ErrStore
	}
	if h.Phase == CRLSuspended || h.Term == f.Term && h.Pending != nil && h.Pending.Number == f.Number && !present(h.Staged) {
		return ErrBusy
	}
	return nil
}

func (s *Store) checkEffectProvider(tx transaction, provider Digest, except uuid.UUID) error {
	pending, err := read[uuid.UUID](tx, s.config.index("effect-provider", provider[:]))
	if err == ErrMissing {
		return nil
	}
	if err != nil {
		return err
	}
	reserved, err := s.reservation(tx, pending)
	if err != nil {
		return ErrStore
	}
	current, err := s.effect(tx, reserved)
	if err != nil || current.Plan.Binding.Provider != provider {
		return ErrStore
	}
	if current.State == EffectUncertain && pending != except {
		return ErrBusy
	}
	return nil
}

func (g *Guard) preparePublication(s *Store, a PublicationAuthorization) (publicationPlan, error) {
	var zero publicationPlan
	r := a.Reservation
	f := a.Facts
	if !g.registered(s) || !r.validFor(s) || !present(a.Provider) || f.Intent != decision.PublishCRL ||
		f.Scope.Protocol != decision.Publisher || f.Scope.Generation != r.Owner.Generation || f.Previous != nil ||
		len(f.Scope.Provisioner) > MaxProvisionerBytes || len(f.Scope.Population) > MaxProvisionerBytes {
		return zero, ErrInvalid
	}
	if a.Policy.Exception != nil {
		exception := *a.Policy.Exception
		a.Policy.Exception = &exception
	}
	a.Facts.Now = time.Time{}
	p := publicationPlan{owner: g, store: s, auth: a, hash: publicHash(a), start: s.now().UTC()}
	f.Now = p.start
	if !present(p.hash) || !decision.Evaluate(f, a.Policy).Allowed() {
		return zero, ErrConflict
	}
	h, err := p.publicationStatus()
	if err != nil {
		return zero, err
	}
	if h.Phase == CRLSuspended || h.Term != r.Term || h.Policy.Owner != r.Owner {
		return zero, ErrConflict
	}
	p.scope = h.Policy
	c, err := s.LoadPath(r.Owner)
	if err != nil {
		return zero, err
	}
	// The publication path remains usable with stale parent evidence.
	// Revoked, invalid or missing evidence is never sufficient.
	p.issuer = IssuerSpec{Path: r.Owner, KeyRef: c.KeyRef, Profile: f.Scope.Signer, State: decision.RevocationOnly, CRLScope: r.Scope}
	if len(c.DER) > 1 {
		evidence, _, err := s.ParentStatus(r.Owner)
		if err != nil {
			return zero, err
		}
		p.issuer.MaxAgeSeconds = evidence.MaxAgeSeconds
	}
	p.checked, err = s.inspectIssuer(p.issuer, p.start)
	if err != nil {
		return zero, err
	}
	for _, peer := range g.stores {
		head, err := peer.CurrentRevision()
		if err != nil {
			return zero, err
		}
		if peer == s && head.Number != r.Revision {
			return zero, ErrConflict
		}
		p.versions = append(p.versions, head)
	}
	return p, nil
}

func (p *publicationPlan) claims(reserve, exclusive bool) []access {
	claims := make(resources)
	for _, domain := range p.owner.domains {
		claims.add(1, false, "policy", domain[:])
	}
	r := p.auth.Reservation
	domain := p.store.config.Site.Domain
	for _, key := range p.checked.keys {
		for _, part := range guardParts(key) {
			claims.key(part, false)
		}
	}
	claims.add(2, false, "generation", domain[:], r.Owner.Generation[:])
	claims.add(2, false, "version", domain[:], r.Owner.Version[:])
	claims.add(2, false, "path", domain[:], r.Owner.Chain[:])
	claims.add(4, exclusive, "publication", domain[:], r.Scope[:])
	if reserve {
		claims.add(5, true, "handle", p.auth.Provider[:])
	}
	return claims.ordered()
}

// checkPeer runs under the ordered material claims. All participant stores
// must still be installed at the advertised versions, with all components
// clear and no end-entity assignment to any issuing key.
func (p *publicationPlan) checkPeer(s *Store, tx transaction, want Revision, reserve bool) error {
	if !p.owner.registered(s) {
		return ErrClosed
	}
	if err := p.owner.checkDomains(s, tx); err != nil {
		return err
	}
	head, active, err := s.active(tx)
	if err != nil {
		return err
	}
	if head != want {
		return ErrConflict
	}
	if present(head.Candidate) {
		if len(active.Participants) != len(p.owner.domains) {
			return ErrConflict
		}
		for _, domain := range active.Participants {
			if !slices.Contains(p.owner.domains, domain) {
				return ErrConflict
			}
		}
	}
	for _, key := range p.checked.keys {
		for _, part := range guardParts(key) {
			v, err := s.guard(tx, part)
			if err != nil {
				return err
			}
			// Count also includes issued chains. Only an ownerless use is
			// an end-entity assignment.
			if v.Version != 0 || len(v.Owner) == 0 && v.Count > 0 || len(v.Owner) > 0 && !bytes.Equal(v.Owner, key.Canonical()) {
				return ErrConflict
			}
			if s == p.store && len(v.Owner) == 0 {
				return ErrStore
			}
		}
	}
	if reserve {
		if err := s.checkEffectProvider(tx, p.auth.Provider, uuid.Nil); err != nil {
			return err
		}
		if err := s.checkCRLProvider(tx, p.auth.Provider); err != nil {
			return err
		}
	}
	if s != p.store {
		return nil
	}
	r := p.auth.Reservation
	if head.Number != r.Revision {
		return ErrConflict
	}
	if present(p.auth.Candidate) {
		active, err = p.checkProposal(tx, head, active)
		if err != nil {
			return err
		}
	} else {
		state, err := s.issuerState(tx, r.Owner.Generation, head, active)
		if err != nil {
			return err
		}
		if state != p.auth.Facts.State {
			return ErrConflict
		}
	}
	if present(head.Candidate) || present(p.auth.Candidate) {
		spec := active.issuer(r.Owner.Generation)
		if spec.Path != r.Owner || spec.CRLScope != r.Scope || spec.KeyRef != p.issuer.KeyRef || spec.Profile != p.issuer.Profile || spec.MaxAgeSeconds != p.issuer.MaxAgeSeconds {
			return ErrConflict
		}
	}
	now, err := s.referenceTime(p.start)
	if err != nil {
		return err
	}
	f := p.auth.Facts
	f.Now = now
	if !decision.Evaluate(f, p.auth.Policy).Allowed() {
		return ErrConflict
	}
	if err := s.recheckIssuer(tx, p.issuer, p.checked, now); err != nil {
		return err
	}
	if p.continuity {
		if err := s.checkContinuityProducer(tx, r, p.auth.Candidate, now); err != nil {
			return err
		}
	}
	if !reserve {
		hash, err := read[Digest](tx, s.config.index("crl-authorization", r.Scope[:], []byte(r.Number)))
		if err != nil {
			return ErrStore
		}
		if hash != p.hash {
			return ErrConflict
		}
	}
	return nil
}

func (p *publicationPlan) admit(ctx context.Context, reserve bool, mutation bool, action func(transaction) error) (*ticket, error) {
	g := p.owner
	t, err := g.acquire(ctx, p.claims(reserve, mutation), false)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			g.release(t)
		}
	}()
	var local Revision
	for i, peer := range g.stores {
		if peer == p.store {
			local = p.versions[i]
			continue
		}
		if err = peer.run(false, func(tx transaction) error { return p.checkPeer(peer, tx, p.versions[i], reserve) }); err != nil {
			return nil, err
		}
	}
	check := func(tx transaction) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := p.checkPeer(p.store, tx, local, reserve); err != nil {
			return err
		}
		return action(tx)
	}
	if mutation {
		err = p.store.runPublication(check)
	} else {
		err = p.store.run(false, check)
	}
	if err != nil {
		return nil, err
	}
	if reserve {
		g.signing(t)
		keep = true
		return t, nil
	}
	return nil, nil
}

type liveProducer struct {
	Domain      uuid.UUID
	Reservation CRLReservation
}

// A reservation alone is uncertain. Only the exact current call can
// temporarily prove progress. Cancellation, return, panic and restart
// withdraw that evidence. Once verified bytes are staged the live call is
// unnecessary. The existing published list must remain fresh throughout.
func (g *Guard) producing(s *Store, r CRLReservation) bool {
	ctx, ok := g.producers.Load(liveProducer{s.config.Site.Domain, r})
	return ok && ctx.(context.Context).Err() == nil
}

// SignCRL commits exactly once before invoking the actual provider. It
// holds no registry transaction during signing. A failure after commitment
// leaves a consumed number and requires observation or fenced recovery.
func (g *Guard) SignCRL(ctx context.Context, s *Store, a PublicationAuthorization, sign func() ([]byte, error)) (Digest, error) {
	if ctx == nil || sign == nil {
		return Digest{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Digest{}, err
	}
	p, err := g.preparePublication(s, a)
	if err != nil {
		return Digest{}, err
	}
	r := a.Reservation
	t, err := p.admit(ctx, true, true, func(tx transaction) error {
		fence := publicationFence{Scope: r.Scope, Term: r.Term, Number: r.Number}
		if p.continuity {
			fence.Candidate = p.auth.Candidate
			fence.Owner = r.Owner
			if err := s.reserveContinuityCRL(tx, r, p.auth.Candidate); err != nil {
				return err
			}
		} else if err := s.reserveCRL(tx, r); err != nil {
			return err
		}
		if present(p.auth.Candidate) && !p.continuity {
			if err := write(tx, s.config.index("prepublication", r.Scope[:]), p.auth.Candidate); err != nil {
				return err
			}
		}
		if err := insert(tx, s.config.index("crl-authorization", r.Scope[:], []byte(r.Number)), p.hash); err != nil {
			return err
		}
		return write(tx, s.config.index("crl-provider", a.Provider[:]), fence)
	})
	if err != nil {
		return Digest{}, err
	}
	der, err := func() ([]byte, error) {
		defer g.release(t)
		if ctx.Err() != nil {
			return nil, ErrUncertain
		}
		live := liveProducer{s.config.Site.Domain, r}
		g.producers.Store(live, ctx)
		defer g.producers.Delete(live)
		return sign()
	}()
	if err != nil || len(der) == 0 || len(der) > composite.MaxCompositeCRLDERBytes {
		return Digest{}, ErrUncertain
	}
	der = bytes.Clone(der)
	if p.continuity {
		return p.stageContinuity(ctx, der)
	}
	if err = s.verifyCRL(p.scope, r, der, s.now().UTC()); err != nil {
		return Digest{}, ErrUncertain
	}
	_, err = p.admit(ctx, false, true, func(tx transaction) error {
		if !currentList(der, s.now().UTC()) {
			return ErrConflict
		}
		return s.stageCRL(tx, r, der)
	})
	if err != nil {
		return Digest{}, ErrUncertain
	}
	return sha256.Sum256(der), nil
}
