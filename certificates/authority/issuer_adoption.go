// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// Synchronize observes a shared committed head and adopts only a locally
// staged approved successor. There is no notification dependency. Fixed and
// process-local registries retain their existing behavior.
func (r *IssuerRuntime) Synchronize(ctx context.Context) error {
	if r == nil || r.owner == nil || ctx == nil {
		return registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !r.owner.guard.Shared() {
		m := r.owner.administration.Load()
		if m == nil || m.plans.Load() == nil {
			return nil
		}
	}
	head, err := r.owner.store.CurrentRevision()
	if err != nil {
		return err
	}
	current := r.snapshot()
	if current == nil {
		return registry.ErrClosed
	}
	if current.revision == head {
		return nil
	}
	m := r.owner.administration.Load()
	if m == nil {
		return registry.ErrMissing
	}
	_, err = m.AdoptCommitted(ctx)
	return err
}

// Adopt verifies an already committed successor against an independently
// prepared local catalog. It never activates, signs a business object or
// publishes a CRL. The caller retains catalog ownership on refusal.
func (r *IssuerRuntime) Adopt(ctx context.Context, p RevisionPermit, c IssuerCandidate) (RevisionStatus, error) {
	return r.install(ctx, p, c, AdoptRevision)
}

// AdoptCommitted consumes only a candidate already staged by this local
// operator. SQL cannot introduce an anchor, source or approval. No remote
// principal or request can supply a replacement catalog through this method.
// A lagging instance remains closed to effects until these checks succeed.
func (m *IssuerAdministration) AdoptCommitted(ctx context.Context) (RevisionStatus, error) {
	if m == nil || ctx == nil {
		return RevisionStatus{}, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return RevisionStatus{}, err
	}
	if !m.stage.TryLock() {
		return RevisionStatus{}, registry.ErrConflict
	}
	defer m.stage.Unlock()
	return m.adoptCommittedLocked(ctx)
}

func (m *IssuerAdministration) adoptCommittedLocked(ctx context.Context) (RevisionStatus, error) {
	o := m.runtime.owner
	head, err := o.store.CurrentRevision()
	if err != nil {
		return RevisionStatus{}, err
	}
	current := m.runtime.snapshot()
	if current == nil {
		return RevisionStatus{}, registry.ErrClosed
	}
	if head == current.revision {
		return current.status(time.Now().UTC()), nil
	}
	if m.pending == nil {
		return RevisionStatus{}, registry.ErrMissing
	}
	c := *m.pending
	if c.Activation.Expected != current.revision || c.Activation.Candidate != head.Candidate || head.Number != current.revision.Number+1 {
		return RevisionStatus{}, registry.ErrConflict
	}
	c.Activation.Expected = head
	p := RevisionPermit{Action: AdoptRevision, Expected: head, Candidate: head.Candidate, Epoch: c.Activation.Epoch, Approval: c.Activation.Approval}
	status, err := m.runtime.Adopt(ctx, p, c)
	if status.Revision.Number != 0 {
		m.pending = nil
	}
	return status, err
}

// A concurrent identical administrative activation observes its durable
// result. This is called only after the ordinary current principal check and
// under the stage lock. It cannot change the head or import a local catalog.
func (m *IssuerAdministration) completedActivation(ctx context.Context, in RevisionSelection) (RevisionStatus, bool, error) {
	o := m.runtime.owner
	if !o.guard.Shared() {
		return RevisionStatus{}, false, nil
	}
	if err := ctx.Err(); err != nil {
		return RevisionStatus{}, true, err
	}
	head, err := o.store.CurrentRevision()
	if err != nil {
		return RevisionStatus{}, true, err
	}
	if in.Authority != o.store.AuthorityID() || in.Epoch != o.store.Epoch() ||
		in.Expected == 0 || head.Number <= in.Expected || head.Number-in.Expected != 1 || head.Candidate != in.Candidate {
		return RevisionStatus{}, false, nil
	}
	proposal, err := o.store.LoadProposal(in.Candidate)
	if err != nil || proposal.Expected != in.Expected || proposal.Epoch != in.Epoch {
		return RevisionStatus{}, true, registry.ErrConflict
	}
	status, err := m.adoptCommittedLocked(ctx)
	return status, true, err
}
