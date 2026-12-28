// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// Guard coordinates a fixed, locally owned set of registries. It is
// installed offline before serving. Reopening any member requires reopening
// the entire set. No transaction is held while waiting on a resource.
type Guard struct {
	mu        sync.Mutex
	stores    []*Store
	domains   []uuid.UUID
	mtc       []mtcParticipant
	wait      time.Duration
	capacity  int
	changed   chan struct{}
	queue     []*ticket
	running   map[*ticket]bool
	closed    bool
	frozen    map[resource]bool
	producers sync.Map // liveProducer to context.Context, scoped to this guard lifetime
}

type resource struct {
	Rank byte
	Key  Digest
}

type access struct {
	Resource  resource
	Exclusive bool
}

type resources map[resource]bool

func (r resources) add(rank byte, exclusive bool, tag string, parts ...[]byte) {
	k := resource{Rank: rank, Key: sha256.Sum256(encode(append([][]byte{[]byte(tag)}, parts...)...))}
	r[k] = exclusive || r[k]
}
func (r resources) key(part identity.PublicKey, exclusive bool) {
	hash := sha256.Sum256(part.GuardMaterial())
	r.add(2, exclusive, "material", hash[:])
}
func (r resources) ordered() []access {
	out := make([]access, 0, len(r))
	for k, x := range r {
		out = append(out, access{Resource: k, Exclusive: x})
	}
	slices.SortFunc(out, func(a, b access) int { return compareResource(a.Resource, b.Resource) })
	return out
}
func compareResource(a, b resource) int {
	if a.Rank != b.Rank {
		return int(a.Rank) - int(b.Rank)
	}
	return bytes.Compare(a.Key[:], b.Key[:])
}
func conflicts(a, b []access) bool {
	for len(a) > 0 && len(b) > 0 {
		switch n := compareResource(a[0].Resource, b[0].Resource); {
		case n < 0:
			a = a[1:]
		case n > 0:
			b = b[1:]
		default:
			if a[0].Exclusive || b[0].Exclusive {
				return true
			}
			a = a[1:]
			b = b[1:]
		}
	}
	return false
}

// NewGuard pins the exact participant set in each store. A failed partial
// installation never enables signing. Repeat with the same set offline.
// wait bounds acquisition, not signature duration. capacity bounds admitted
// work and queued requests. Security declarations take priority.
func NewGuard(stores []*Store, wait time.Duration, capacity int) (*Guard, error) {
	return newGuard(stores, nil, wait, capacity)
}

func newGuard(stores []*Store, participants []MTCParticipant, wait time.Duration, capacity int) (*Guard, error) {
	if len(stores) == 0 || len(stores) > MaxPlanIssuers || wait <= 0 || capacity < 1 || capacity > MaxPlanBindings {
		return nil, ErrInvalid
	}
	g := &Guard{
		stores:   slices.Clone(stores),
		wait:     wait,
		capacity: capacity,
		changed:  make(chan struct{}),
		running:  make(map[*ticket]bool),
		frozen:   make(map[resource]bool),
	}
	for _, s := range stores {
		if s == nil || s.importing || !s.config.valid() || s.effects.Load() != nil {
			return nil, ErrInvalid
		}
	}
	slices.SortFunc(g.stores, func(a, b *Store) int { return bytes.Compare(a.config.Site.Domain[:], b.config.Site.Domain[:]) })
	for _, s := range g.stores {
		if slices.Contains(g.domains, s.config.Site.Domain) {
			return nil, ErrConflict
		}
		g.domains = append(g.domains, s.config.Site.Domain)
	}
	if err := g.collectMTC(participants); err != nil {
		return nil, err
	}
	var missing []*Store
	for _, s := range g.stores {
		err := s.run(false, func(tx transaction) error {
			err := g.checkDomains(s, tx)
			if err == ErrMissing {
				missing = append(missing, s)
				return g.bindMTC(s, tx, true, false)
			}
			if err != nil {
				return err
			}
			return g.bindMTC(s, tx, false, false)
		})
		if err != nil {
			return nil, err
		}
	}
	for _, s := range missing {
		err := s.runPublication(func(tx transaction) error {
			if err := g.checkDomains(s, tx); err != ErrMissing {
				return err
			}
			if err := g.bindMTC(s, tx, true, true); err != nil {
				return err
			}
			return insert(tx, s.config.index("effect-domains"), g.domains)
		})
		if err != nil {
			return nil, err
		}
	}
	for _, s := range g.stores {
		if len(g.mtc) == 0 || slices.Contains(missing, s) {
			continue
		}
		if err := s.runPublication(func(tx transaction) error {
			return g.bindMTC(s, tx, false, true)
		}); err != nil {
			return nil, err
		}
	}
	for _, s := range g.stores {
		if !s.effects.CompareAndSwap(nil, g) {
			for _, other := range g.stores {
				other.effects.CompareAndSwap(g, nil)
			}
			return nil, ErrBusy
		}
	}
	// Startup owns these handles before any producer is dispatched. Preserve
	// durable results and numbers while releasing abandoned pending slots.
	for _, s := range g.stores {
		if err := s.cleanIncompleteCRLs(); err != nil {
			for _, other := range g.stores {
				other.effects.CompareAndSwap(g, nil)
			}
			return nil, err
		}
	}
	return g, nil
}

func (g *Guard) checkDomains(s *Store, tx transaction) error {
	ids, err := read[[]uuid.UUID](tx, s.config.index("effect-domains"))
	if err != nil {
		return err
	}
	if !slices.Equal(ids, g.domains) {
		return ErrConflict
	}
	return g.checkMTCParticipants()
}

type ticket struct {
	claims   []access
	priority bool
	// A result-storage continuation remains live even while queued.
	continuation bool
}

func (g *Guard) signal() {
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *Guard) available(t *ticket) bool {
	for running := range g.running {
		if conflicts(t.claims, running.claims) {
			return false
		}
	}
	for _, q := range g.queue {
		if q == t {
			break
		}
		if conflicts(t.claims, q.claims) {
			return false
		}
	}
	return true
}

func (g *Guard) blocked(claims []access) bool {
	for _, a := range claims {
		if g.frozen[a.Resource] {
			return true
		}
	}
	return false
}

// Atomic admission of a sorted, coalesced footprint precludes promotion
// and partial holds. A queued block overtakes readers, never a prior block.
func (g *Guard) acquire(ctx context.Context, claims []access, priority bool) (*ticket, error) {
	return g.acquireTicket(ctx, claims, priority, nil)
}

// A continuation reuses its admitted slot while acquiring a new footprint.
// It joins the ordinary queue and keeps the guard alive on failure. It cannot
// promote claims: the provider footprint must have been released first.
func (g *Guard) acquireTicket(ctx context.Context, claims []access, priority bool, prior *ticket) (*ticket, error) {
	if ctx == nil || len(claims) == 0 {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, g.wait)
	defer cancel()
	t := &ticket{claims: claims, priority: priority}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, ErrClosed
	}
	if prior == nil && !priority && len(g.queue)+len(g.running) >= g.capacity {
		return nil, ErrBusy
	}
	if prior != nil {
		if priority || !g.running[prior] || len(prior.claims) != 0 {
			return nil, ErrInvalid
		}
		t = prior
		t.continuation = true
		delete(g.running, t)
		t.claims = claims
	}
	if priority {
		if len(g.queue)+len(g.running) >= 2*g.capacity {
			g.freeze(claims)
			return nil, ErrBusy
		}
		pos := 0
		for pos < len(g.queue) && g.queue[pos].priority {
			pos++
		}
		g.queue = slices.Insert(g.queue, pos, t)
	} else {
		g.queue = append(g.queue, t)
	}
	g.signal()
	defer func() {
		i := slices.Index(g.queue, t)
		g.queue = slices.Delete(g.queue, i, i+1)
		if prior != nil && !g.running[t] {
			t.claims = nil
			g.running[t] = true
		}
		g.signal()
	}()
	for {
		if g.closed {
			return nil, ErrClosed
		}
		if err := ctx.Err(); err != nil {
			if priority {
				g.freeze(claims)
			}
			return nil, err
		}
		if !priority && g.blocked(claims) {
			return nil, ErrConflict
		}
		if g.available(t) {
			g.running[t] = true
			return t, nil
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		}
		g.mu.Lock()
	}
}

func (g *Guard) freeze(claims []access) {
	for _, a := range claims {
		if !a.Exclusive {
			continue
		}
		if len(g.frozen) >= g.capacity {
			// Exhaustion requires offline examination rather than dropping fences.
			g.closed = true
			break
		}
		g.frozen[a.Resource] = true
	}
	g.signal()
}

func (g *Guard) release(t *ticket) {
	g.mu.Lock()
	delete(g.running, t)
	g.signal()
	g.mu.Unlock()
}

// Retain only the provider handle during the potentially slow call. The
// durable journal, not this transient ticket, protects against a replay.
func (g *Guard) signing(t *ticket) {
	g.retainRank(t, 5)
}

// Retention only drops existing claims. Never acquire a new resource or
// promote a reader after admission.
func (g *Guard) retainRank(t *ticket, rank byte) {
	g.mu.Lock()
	t.claims = slices.DeleteFunc(t.claims, func(a access) bool { return a.Resource.Rank != rank })
	g.signal()
	g.mu.Unlock()
}

func (s *Store) withBlock(key identity.PublicKey, component Digest, write func() error) error {
	g := s.effects.Load()
	if g == nil {
		return write()
	}
	parts, err := compromisedParts(key, component)
	if err != nil {
		return err
	}
	claims := make(resources)
	for _, part := range parts {
		claims.key(part, true)
	}
	return g.priority(claims, write)
}

func (s *Store) withRevocation(ctx context.Context, r RevocationRequest, scope Digest, write func() error) error {
	g := s.effects.Load()
	if g == nil {
		return ErrClosed
	}
	claims := make(resources)
	claims.add(1, false, "policy", s.config.Site.Domain[:])
	claims.add(4, true, "publication", s.config.Site.Domain[:], scope[:])
	claims.add(3, true, "issuance", s.config.Site.Domain[:], r.Issuance[:])
	if r.Reason == 1 {
		err := s.run(false, func(tx transaction) error {
			v, err := s.reservation(tx, r.Issuance)
			if err != nil {
				return err
			}
			key, err := identity.ParseSPKI(v.Request.SPKI)
			if err != nil {
				return ErrStore
			}
			parts, err := compromisedParts(key, r.Component)
			if err != nil {
				return err
			}
			for _, part := range parts {
				claims.key(part, true)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return g.priorityContext(ctx, claims, write)
}

func (g *Guard) priority(claims resources, write func() error) error {
	return g.priorityContext(context.Background(), claims, write)
}

func (g *Guard) priorityContext(ctx context.Context, claims resources, write func() error) error {
	t, err := g.acquire(ctx, claims.ordered(), true)
	if err != nil {
		return err
	}
	defer g.release(t)
	err = write()
	if err == ErrUncertain || err == ErrStore {
		g.mu.Lock()
		g.freeze(t.claims)
		g.mu.Unlock()
	}
	return err
}
