// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"slices"

	"github.com/google/uuid"
)

// The current revision is deliberately absent. Repeating an operation
// observes the original choice before the current default is consulted.
type routingKey struct {
	Protocol                                               Protocol
	Provisioner                                            string
	Intent, Principal, RequestHash, CSRHash, SignedCSRHash Digest
	Explicit                                               uuid.UUID
	Previous                                               uuid.UUID `json:",omitzero"`
	Operation                                              Operation `json:",omitzero"`
	Population                                             string    `json:",omitempty"`
	GroupName                                              string    `json:",omitempty"`
}

func (r Selection) normalize() (routingKey, error) {
	if (r.Protocol != Native && r.Protocol != RA) || !validProvisioner(r.Provisioner) || !present(r.Intent) || !present(r.Principal) || !present(r.RequestHash) || r.Protocol == Native && !present(r.CSRHash) {
		return routingKey{}, ErrInvalid
	}
	if present(r.SignedCSRHash) && r.SignedCSRHash != r.CSRHash {
		return routingKey{}, ErrConflict
	}
	k := routingKey{
		Protocol: r.Protocol, Provisioner: r.Provisioner, Intent: r.Intent, Principal: r.Principal,
		RequestHash: r.RequestHash, CSRHash: r.CSRHash, SignedCSRHash: r.SignedCSRHash,
	}
	if r.GroupSelector != nil || r.SignedGroupSelector != nil {
		if r.Protocol != Native || len(r.GroupSelector) != 1 || len(r.SignedGroupSelector) != 1 ||
			!ValidGroupName(r.GroupSelector[0]) {
			return routingKey{}, ErrInvalid
		}
		if r.SignedGroupSelector[0] != r.GroupSelector[0] || !present(r.SignedCSRHash) {
			return routingKey{}, ErrConflict
		}
		k.GroupName = r.GroupSelector[0]
	}
	if r.Selector == nil && r.SignedSelector == nil {
		return k, nil
	}
	if r.Protocol != Native || len(r.Selector) != 1 || len(r.SignedSelector) != 1 || len(r.Selector[0]) != 36 || len(r.SignedSelector[0]) != 36 {
		return routingKey{}, ErrInvalid
	}
	id, err := uuid.Parse(r.Selector[0])
	if err != nil || !validID(id) || id.String() != r.Selector[0] {
		return routingKey{}, ErrInvalid
	}
	if r.SignedSelector[0] != r.Selector[0] || !present(r.SignedCSRHash) {
		return routingKey{}, ErrConflict
	}
	k.Explicit = id
	return k, nil
}

func (k routingKey) resolve(p Proposal) (IssuerSpec, error) {
	b, err := p.binding(k.Protocol, k.Provisioner, k.Principal)
	if err != nil && k.Protocol == ACME {
		return IssuerSpec{}, ErrNoOrderBinding
	}
	if err != nil {
		return IssuerSpec{}, err
	}
	// ACME replaces binds the group, never the previous issuer.
	target := b.Fixed
	if validID(k.Previous) && k.Protocol != ACME {
		if b.EffectivePopulation() != population(k.Population) || k.Protocol != Native || !validID(k.Explicit) || (k.Operation != Renew && k.Operation != Rekey) {
			return IssuerSpec{}, ErrConflict
		}
		// New issuance bindings never retarget or withdraw a holder's
		// generation. The receipt, lifecycle state and live rights govern it.
		target = k.Explicit
	} else if validID(target) {
		if validID(k.Explicit) {
			return IssuerSpec{}, ErrConflict
		}
	} else {
		if k.Protocol != Native || !present(k.CSRHash) || k.SignedCSRHash != k.CSRHash {
			return IssuerSpec{}, ErrConflict
		}
		target = k.Explicit
		if target == uuid.Nil {
			target = b.Default
		}
		if !slices.Contains(b.Allowed, target) {
			return IssuerSpec{}, ErrConflict
		}
	}
	v := p.issuer(target)
	if !usableForBinding(v.State) {
		return IssuerSpec{}, ErrConflict
	}
	return v, nil
}

type route struct {
	Request    routingKey
	Assignment Assignment
}

func (s *Store) route(tx transaction, protocol Protocol, intent, principal Digest) (route, bool, error) {
	id := s.config.index("route", []byte(protocol), intent[:])
	seal := s.config.index("route-seal", []byte(protocol), intent[:])
	v, err := read[route](tx, id)
	if err == ErrMissing && requireAbsent(tx, seal) == nil {
		return route{}, false, nil
	}
	if err == nil && v.Request.Principal != principal {
		// Hide even a damaged proof from a foreign principal.
		return route{}, false, ErrMissing
	}
	if err != nil || v.Request.Intent != intent || v.Request.Protocol != protocol || !v.Assignment.Valid() || v.Assignment.Authority != s.AuthorityID() {
		return route{}, false, ErrStore
	}
	d, err := read[Digest](tx, seal)
	if err != nil || !present(d) || d != publicHash(v) {
		return route{}, false, ErrStore
	}
	return v, true, nil
}

// An absent routing record is distinct from an unauthorized observation.
// A prior reservation, including an imported one, forbids resolving a new
// route even when its operation predates the routing record.
func (s *Store) previousRoute(tx transaction, k routingKey) (Assignment, bool, error) {
	v, found, err := s.route(tx, k.Protocol, k.Intent, k.Principal)
	if err != nil {
		return Assignment{}, false, err
	}
	if !found {
		id, err := read[uuid.UUID](tx, s.config.index("intent", []byte(k.Protocol), k.Intent[:]))
		if err == ErrMissing {
			return Assignment{}, false, nil
		}
		if err != nil {
			return Assignment{}, false, err
		}
		prior, err := s.reservation(tx, id)
		if err != nil || prior.Request.Protocol != k.Protocol || prior.Request.Intent != k.Intent {
			return Assignment{}, false, ErrStore
		}
		if prior.Request.Principal != k.Principal {
			return Assignment{}, false, ErrMissing
		}
		return Assignment{}, false, ErrConflict
	}
	if v.Request != k {
		return Assignment{}, false, ErrConflict
	}
	return v.Assignment, true, nil
}

// AssignIssuer fixes a native or RA intention. Identical requests retrieve
// the original route, even after a change of default. This observation does
// not transfer permission to reserve, sign or retry an uncertain operation.
func (g *Guard) AssignIssuer(ctx context.Context, s *Store, expected Revision, req Selection) (Assignment, error) {
	if ctx == nil || !g.registered(s) || s.importing {
		return Assignment{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Assignment{}, err
	}
	k, err := req.normalize()
	if err != nil {
		return Assignment{}, err
	}
	var prior Assignment
	var found bool
	err = s.run(false, func(tx transaction) error {
		var err error
		prior, found, err = s.previousRoute(tx, k)
		return err
	})
	if err != nil || found {
		return prior, err
	}
	return g.assign(ctx, s, expected, k, nil)
}

// AssignOrder invokes create once under a shared revision fence. The callback
// must only insert the authenticated order and its immutable assignment
// atomically in its own store, without reentry, remote authorization or
// signature. No registry transaction spans the callback or retries it.
func (g *Guard) AssignOrder(ctx context.Context, s *Store, expected Revision, provisioner string, create func(Assignment) error) error {
	if ctx == nil || !g.registered(s) || s.importing || !validProvisioner(provisioner) || create == nil {
		return ErrInvalid
	}
	return g.AssignAuthenticatedOrder(ctx, s, expected, provisioner, Digest{}, create)
}

// AssignAuthenticatedReplacement selects the current group of the exact
// ACME leaf. The account and DER must come from the authenticated replacement
// check. The callback follows the same insertion contract as AssignOrder.
func (g *Guard) AssignAuthenticatedReplacement(ctx context.Context, s *Store, expected Revision, provisioner string, account Digest, der []byte, create func(Assignment) error) error {
	if ctx == nil || !g.registered(s) || s.importing || !validProvisioner(provisioner) || !present(account) || create == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	prior, err := s.ByLeaf(der)
	if err != nil {
		return err
	}
	k := routingKey{Protocol: ACME, Provisioner: provisioner, Principal: account, Previous: prior.ID}
	_, err = g.assign(ctx, s, expected, k, create)
	return err
}

// AssignAuthenticatedOrder selects a fixed binding for the verified ACME account.
// A zero principal only permits the provisioner-wide default binding.
func (g *Guard) AssignAuthenticatedOrder(ctx context.Context, s *Store, expected Revision, provisioner string, principal Digest, create func(Assignment) error) error {
	if ctx == nil || !g.registered(s) || s.importing || !validProvisioner(provisioner) || create == nil {
		return ErrInvalid
	}
	k := routingKey{Protocol: ACME, Provisioner: provisioner, Principal: principal}
	_, err := g.assign(ctx, s, expected, k, create)
	return err
}
