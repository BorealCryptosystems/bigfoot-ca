// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"net/url"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

type publicationSetup struct {
	candidate registry.Digest
	owners    map[registry.Digest]registry.IssuerSpec
	changed   map[registry.Digest]bool
}

// Resolve by succession rather than declaration order. A single scope
// keeps one publisher across successive rotations. The registry verifies
// each link and all historical obligations under its write transaction.
func publicationOwners(spec registry.RevisionSpec) (map[registry.Digest]registry.IssuerSpec, error) {
	all := make(map[uuid.UUID]registry.IssuerSpec)
	required := make(map[registry.Digest]int)
	for _, v := range spec.Issuers {
		all[v.Path.Generation] = v
		if v.State != decision.Retired && v.CRLScope != (registry.Digest{}) {
			required[v.CRLScope]++
		}
	}
	replaced := make(map[uuid.UUID]bool)
	for _, v := range spec.Issuers {
		if v.ContinuityFrom == uuid.Nil || v.CRLScope == (registry.Digest{}) {
			continue
		}
		if old, ok := all[v.ContinuityFrom]; ok && old.CRLScope == v.CRLScope {
			if replaced[v.ContinuityFrom] || old.State != decision.RevocationOnly && old.State != decision.Retired {
				return nil, registry.ErrConflict
			}
			replaced[v.ContinuityFrom] = true
		}
	}
	out := make(map[registry.Digest]registry.IssuerSpec)
	for _, v := range spec.Issuers {
		if v.State == decision.Retired || v.CRLScope == (registry.Digest{}) || replaced[v.Path.Generation] {
			continue
		}
		if _, ok := out[v.CRLScope]; ok {
			return nil, registry.ErrConflict
		}
		out[v.CRLScope] = v
		for n := 0; n < len(all); n++ {
			if v.State != decision.Retired {
				required[v.CRLScope]--
			}
			prior, ok := all[v.ContinuityFrom]
			if !ok || prior.CRLScope != v.CRLScope {
				break
			}
			v = prior
		}
	}
	for _, n := range required {
		if n != 0 {
			return nil, registry.ErrConflict
		}
	}
	return out, nil
}

// buildLists prepares the future routing table off to the side. Shared
// locations stay on the old owner until the registry transfers the scope.
func (o *runtimeOwner) buildLists(c IssuerCandidate, p registry.Proposal, action RevisionAction) (*ScopedLists, error) {
	owners, err := publicationOwners(p.Spec)
	if err != nil {
		return nil, err
	}
	setup := &publicationSetup{candidate: c.Activation.Candidate, owners: owners, changed: make(map[registry.Digest]bool)}
	for ref, v := range setup.owners {
		if v.ContinuityFrom != uuid.Nil && action != ReopenRevision && action != RepairPublication && action != AdoptRevision {
			current, err := o.store.CRLStatus(ref)
			if err == registry.ErrMissing || err == nil && current.Policy.Owner.Generation != v.Path.Generation {
				setup.changed[ref] = true
			} else if err != nil {
				return nil, err
			}
		}
	}
	x, err := newScopedLists(o.store, o.guard, c.Keys, c.Policies.Publication, c.Policies.Revocation, o.lifetime, nil, setup)
	if err != nil {
		return nil, err
	}
	var urls []string
	for _, ref := range x.order {
		h, err := x.status(ref)
		if err != nil {
			return nil, err
		}
		urls = append(urls, locations(h.Policy)...)
	}
	x.read, err = o.bind(x, urls)
	if err != nil {
		return nil, err
	}
	if x.read == nil {
		return nil, registry.ErrInvalid
	}
	if action != PublishCandidate {
		x.preparation = nil
	} else {
		x.pinned = c.Activation.Expected
	}
	return x, nil
}

func (x *ScopedLists) status(ref registry.Digest) (registry.CRLStatus, error) {
	if setup := x.preparation; setup != nil && setup.changed[ref] {
		h, _, err := x.store.ContinuityPublication(setup.candidate, setup.owners[ref].Path)
		return h, err
	}
	return x.store.CRLStatus(ref)
}

func (x *ScopedLists) checkPin() error {
	_, err := x.revision()
	return err
}

func (x *ScopedLists) revision() (registry.Revision, error) {
	head, err := x.store.CurrentRevision()
	if err != nil {
		return registry.Revision{}, err
	}
	if x.pinned.Number != 0 && head != x.pinned {
		return registry.Revision{}, registry.ErrConflict
	}
	return head, nil
}

func (x *ScopedLists) checkLocation(ref registry.Digest, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !listRoute(u.Path) {
		return registry.ErrInvalid
	}
	if x.preparation != nil && x.preparation.changed[ref] {
		// The canonical locations come from the isolated continuity receipt.
		// They need not yet resolve in the live index.
		return nil
	}
	found, err := x.store.CRLForURL(raw)
	if err != nil {
		return err
	}
	if found != ref {
		return registry.ErrConflict
	}
	return nil
}

func (x *ScopedLists) publicationState(ref registry.Digest, id uuid.UUID, a *registry.PublicationAuthorization) (decision.IssuerState, error) {
	if setup := x.preparation; setup != nil {
		owner, ok := setup.owners[ref]
		if !ok || owner.Path.Generation != id {
			return 0, registry.ErrConflict
		}
		a.Candidate = setup.candidate
		return owner.State, nil
	}
	return x.store.IssuerState(id)
}

// WithIssuerRuntime installs an already checked local revision. The embedding
// service owns the runtime and must stop the authority before closing it.
func WithIssuerRuntime(r *IssuerRuntime) Option {
	return func(a *Authority) error {
		if a.issuerRuntime != nil || a.scopedLists != nil || a.mtcRole || r == nil {
			return registry.ErrInvalid
		}
		if _, err := r.Current(); err != nil {
			return err
		}
		a.issuerRuntime = r
		return nil
	}
}

func (a *Authority) refreshScoped(ctx context.Context, force bool) error {
	x := a.ScopedLists()
	if x == nil {
		return registry.ErrMissing
	}
	if a.issuerRuntime != nil {
		if _, err := a.issuerRuntime.Current(); err != nil {
			return err
		}
	}
	return x.Refresh(ctx, force)
}

func (a *Authority) hasScopedLists() bool { return a.issuerRuntime != nil || a.scopedLists != nil }

func (a *Authority) scopedLifetime() time.Duration {
	if a.issuerRuntime != nil {
		return a.issuerRuntime.owner.lifetime
	}
	return a.scopedLists.lifetime
}
