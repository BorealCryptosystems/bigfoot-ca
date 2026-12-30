// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"fmt"
	"time"
)

// ErrStaleOrderRevision means the active revision changed before the order
// insertion callback. No order was written. A fresh request can be evaluated.
var ErrStaleOrderRevision = fmt.Errorf("%w: stale order revision", ErrConflict)

// ErrNoOrderBinding reports that this provisioner lacks an ACME binding.
var ErrNoOrderBinding = fmt.Errorf("%w: no ACME issuer binding", ErrConflict)

func (k routingKey) staleRevision() error {
	if k.Protocol == ACME {
		return ErrStaleOrderRevision
	}
	return ErrConflict
}

type routePlan struct {
	key     routingKey
	binding Assignment
	issuer  IssuerSpec
	path    checkedPath
	started time.Time
}

func (g *Guard) assign(ctx context.Context, s *Store, expected Revision, k routingKey, create func(Assignment) error) (Assignment, error) {
	if err := ctx.Err(); err != nil {
		return Assignment{}, err
	}
	p := routePlan{key: k, started: s.now().UTC()}
	err := s.run(false, func(tx transaction) error {
		rev, current, err := s.active(tx)
		if err != nil {
			return err
		}
		if rev != expected {
			return k.staleRevision()
		}
		if !present(rev.Candidate) {
			return ErrConflict
		}
		p.issuer, err = k.resolve(current)
		if err != nil {
			return err
		}
		binding, err := current.binding(k.Protocol, k.Provisioner, k.Principal)
		if err != nil {
			return err
		}
		selectedPopulation := binding.Population
		if selectedPopulation == "all" {
			selectedPopulation = ""
		}
		p.binding = Assignment{Population: selectedPopulation, Authority: s.AuthorityID(), Epoch: s.Epoch(), Revision: rev, Path: p.issuer.Path, Policy: current.Policy}
		return nil
	})
	if err != nil {
		return Assignment{}, err
	}
	p.path, err = s.inspectIssuer(p.issuer, p.started)
	if err != nil {
		return Assignment{}, err
	}
	t, err := g.acquire(ctx, p.claims(g, s), false)
	if err != nil {
		return Assignment{}, err
	}
	defer g.release(t)
	for _, peer := range g.stores {
		if peer == s || g.shared {
			continue
		}
		if err := peer.run(false, func(tx transaction) error { return p.peer(g, peer, tx) }); err != nil {
			return Assignment{}, err
		}
	}
	var result Assignment
	decide := func(tx transaction) error {
		result = Assignment{}
		if err := ctx.Err(); err != nil {
			return err
		}
		if create == nil {
			prior, found, err := s.previousRoute(tx, k)
			if err != nil {
				return err
			}
			if found {
				result = prior
				return nil
			}
		}
		if g.shared {
			if err := g.decisionPeers(s, tx, func(peer *Store, related transaction, _ int) error { return p.peer(g, peer, related) }); err != nil {
				return err
			}
		} else if err := p.peer(g, s, tx); err != nil {
			return err
		}
		if err := p.local(s, tx); err != nil {
			return err
		}
		result = p.binding
		if create != nil {
			return nil
		}
		v := route{Request: k, Assignment: result}
		if err := insert(tx, s.config.index("route", []byte(k.Protocol), k.Intent[:]), v); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return insert(tx, s.config.index("route-seal", []byte(k.Protocol), k.Intent[:]), publicHash(v))
	}
	if create == nil {
		err = s.decision(ctx, decide)
	} else {
		err = s.run(false, decide)
	}
	if err != nil {
		return Assignment{}, err
	}
	if create != nil {
		// The order carries no signing permission. Only its revision must
		// stay stable across the atomic insertion. Never delay a key block
		// or revocation on an external order-store writer.
		g.retainRank(t, 1)
		if err := ctx.Err(); err != nil {
			return Assignment{}, err
		}
		if err := create(result); err != nil {
			return Assignment{}, err
		}
	}
	return result, nil
}

func (p routePlan) claims(g *Guard, s *Store) []access {
	claims := make(resources)
	for _, id := range g.domains {
		claims.add(1, false, "policy", id[:])
	}
	domain := s.config.Site.Domain
	path := p.binding.Path
	claims.add(2, false, "generation", domain[:], path.Generation[:])
	claims.add(2, false, "version", domain[:], path.Version[:])
	claims.add(2, false, "path", domain[:], path.Chain[:])
	for _, key := range p.path.keys {
		for _, part := range guardParts(key) {
			claims.key(part, false)
		}
	}
	if p.key.Protocol != ACME {
		claims.add(3, true, "intent", domain[:], []byte(p.key.Protocol), p.key.Intent[:])
	}
	if present(p.issuer.CRLScope) {
		claims.add(4, false, "publication", domain[:], p.issuer.CRLScope[:])
	}
	return claims.ordered()
}

func (p routePlan) peer(g *Guard, s *Store, tx transaction) error {
	if !g.registered(s) {
		return ErrClosed
	}
	if err := g.checkDomains(s, tx); err != nil {
		return err
	}
	for _, key := range p.path.keys {
		v, err := s.keyStatus(tx, key)
		if err != nil {
			return err
		}
		if v.Blocked {
			return ErrConflict
		}
	}
	return nil
}

func (p routePlan) local(s *Store, tx transaction) error {
	head, current, err := s.active(tx)
	if err != nil {
		return err
	}
	if head != p.binding.Revision {
		return p.key.staleRevision()
	}
	if current.Policy != p.binding.Policy {
		return ErrConflict
	}
	if _, err = s.activationRecord(tx, head); err != nil {
		return err
	}
	if err = s.checkImportedRole(tx, p.issuer.Path.Generation); err != nil {
		return err
	}
	if err = s.checkDNAuthority(tx, p.issuer.Path.Generation); err != nil {
		return err
	}
	at, err := s.referenceTime(p.started)
	if err != nil {
		return err
	}
	if err = s.recheckIssuer(tx, p.issuer, p.path, at); err != nil {
		return err
	}
	if present(p.issuer.CRLScope) {
		return s.checkPublication(tx, Request{Path: p.issuer.Path, Publication: p.issuer.CRLScope}, false)
	}
	return s.revisionScope(tx, p.issuer)
}
