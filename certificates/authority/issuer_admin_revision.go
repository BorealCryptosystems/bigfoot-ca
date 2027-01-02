// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

// RevisionSelection addresses one pre-approved local candidate and one
// exact active base. It cannot introduce a URI, an anchor or a key.
type RevisionSelection struct {
	Authority       uuid.UUID
	Epoch, Expected uint64
	Candidate       registry.Digest
}

type PublicIssuer struct {
	Generation   uuid.UUID                   `json:"generation"`
	State        decision.IssuerState        `json:"state"`
	Profile      decision.Algorithm          `json:"profile"`
	Version      string                      `json:"version"`
	Chain        string                      `json:"chain"`
	Scope        string                      `json:"crlScope,omitempty"`
	Certificates []string                    `json:"certificatesSHA256"`
	DER          [][]byte                    `json:"der,omitempty"`
	Continuity   *registry.ContinuitySummary `json:"continuity,omitempty"`
}

// RevisionView is a projection. It excludes key references, approval
// material and attribution. Paths are ordered from anchor to issuer.
// DER is available for a single selected generation per read.
type RevisionView struct {
	MaxPopulationPrincipals int                       `json:"maxPopulationPrincipals,omitempty"`
	ACMEProfileWarnings     []ACMEProfileWarning      `json:"acmeProfileWarnings,omitempty"`
	Admissible              *bool                     `json:"admissible,omitempty"`
	RevocationLosses        []registry.RevocationLoss `json:"revocationLosses,omitempty"`
	Revocation              []RevocationGrant         `json:"revocation"`
	ACME                    []ACMEAdminSetting        `json:"acme"`
	Renewal                 []RenewalChange           `json:"renewal"`
	Authority               uuid.UUID                 `json:"authority"`
	Epoch                   uint64                    `json:"epoch"`
	Revision                uint64                    `json:"revision"`
	Candidate               string                    `json:"candidate"`
	Policy                  string                    `json:"policySHA256"`
	Issuers                 []PublicIssuer            `json:"issuers"`
	Bindings                []registry.IssuerBinding  `json:"bindings"`
	Policies                []decision.Policy         `json:"policies"`
}

func visiblePolicies(in IssuerPolicies) []decision.Policy {
	out := make([]decision.Policy, 0, len(in.Certificates)+len(in.Publication)+len(in.Revocation))
	add := func(p decision.Policy) {
		out = append(out, visiblePolicy(p))
	}
	for _, v := range in.Certificates {
		add(v)
	}
	for _, v := range in.Revocation {
		add(v.Policy)
	}
	for _, v := range in.Publication {
		add(v.Policy)
	}
	return out
}

func (m *IssuerAdministration) view(ctx context.Context, rev registry.Revision, rows []decision.Policy, grants []RevocationGrant, generation uuid.UUID) (RevisionView, error) {
	var empty RevisionView
	s := m.runtime.owner.store
	plan, err := s.LoadProposal(rev.Candidate)
	if err != nil {
		return empty, err
	}
	result := RevisionView{
		Authority: s.AuthorityID(), Epoch: s.Epoch(), Revision: rev.Number,
		Candidate: fingerprintText(rev.Candidate), Policy: fingerprintText(plan.Policy),
		MaxPopulationPrincipals: plan.Spec.PrincipalLimit(), Bindings: plan.Spec.Bindings, Policies: slices.Clone(rows), Revocation: visibleRevocations(grants),
	}
	for i, row := range result.Policies {
		result.Policies[i] = copyListPolicy(row)
	}
	for _, v := range plan.Spec.Issuers {
		if err = ctx.Err(); err != nil {
			return empty, err
		}
		if generation != uuid.Nil && generation != v.Path.Generation {
			continue
		}
		chain, err := s.LoadPath(v.Path)
		if err != nil {
			return empty, err
		}
		out := PublicIssuer{
			Generation: v.Path.Generation, State: v.State, Profile: v.Profile,
			Version: fingerprintText(v.Path.Version), Chain: fingerprintText(v.Path.Chain),
		}
		if v.CRLScope != (registry.Digest{}) {
			out.Scope = fingerprintText(v.CRLScope)
		}
		for _, der := range chain.DER {
			out.Certificates = append(out.Certificates, fingerprintText(sha256.Sum256(der)))
		}
		if generation != uuid.Nil {
			out.DER = chain.DER
		}
		summary, err := s.ContinuitySummary(rev.Candidate, v.Path.Generation)
		if err == nil {
			out.Continuity = &summary
		} else if !errors.Is(err, registry.ErrMissing) || v.ContinuityFrom != uuid.Nil {
			return empty, registry.ErrStore
		}
		result.Issuers = append(result.Issuers, out)
	}
	if len(result.Issuers) == 0 {
		return empty, registry.ErrMissing
	}
	return result, nil
}

func (a *Authority) CurrentIssuerRevision(ctx context.Context, generation uuid.UUID) (RevisionView, error) {
	m := a.IssuerAdministration()
	g, err := m.principal(ctx, true)
	if err != nil {
		return RevisionView{}, err
	}
	if !g.Read {
		return RevisionView{}, ErrIssuerPermission
	}
	snap := m.runtime.snapshot()
	if snap == nil {
		return RevisionView{}, registry.ErrMissing
	}
	view, err := m.view(ctx, snap.revision, snap.publicRows, snap.publicRevocations, generation)
	if err != nil {
		return RevisionView{}, err
	}
	if err = a.projectEnrollment(&view, snap, snap.certificates, false); err != nil {
		return RevisionView{}, err
	}
	if err = snap.lists.checkPin(); err != nil {
		return RevisionView{}, err
	}
	return view, nil
}

func (m *IssuerAdministration) checkTransition(g IssuerAdminGrant, c *IssuerCandidate) error {
	s := m.runtime.owner.store
	old, err := s.LoadProposal(c.Activation.Expected.Candidate)
	if err != nil {
		return err
	}
	next, err := s.LoadProposal(c.Activation.Candidate)
	if err != nil {
		return err
	}
	pending := make(map[uuid.UUID]decision.IssuerState)
	for _, v := range old.Spec.Issuers {
		pending[v.Path.Generation] = v.State
	}
	for _, v := range next.Spec.Issuers {
		state := pending[v.Path.Generation]
		delete(pending, v.Path.Generation)
		if state == v.State {
			continue
		}
		if (v.State == decision.Restricted || v.State == decision.RevocationOnly) && !g.Restrict ||
			v.State == decision.Retired && !g.Retire {
			return ErrIssuerPermission
		}
	}
	if len(pending) > 0 && !g.Retire {
		return ErrIssuerPermission
	}
	for _, row := range visiblePolicies(c.Policies) {
		if (row.Exception != nil || len(row.Exceptions) != 0) && !g.AllowException {
			return ErrIssuerPermission
		}
	}
	return nil
}

// PreviewIssuerRevision validates and projects the local candidate without activating it.
func (a *Authority) PreviewIssuerRevision(ctx context.Context, in RevisionSelection) (RevisionView, error) {
	m := a.IssuerAdministration()
	g, err := m.principal(ctx, true)
	if err != nil {
		return RevisionView{}, err
	}
	if !g.Validate {
		return RevisionView{}, ErrIssuerPermission
	}
	if !m.stage.TryLock() {
		return RevisionView{}, registry.ErrConflict
	}
	defer m.stage.Unlock()
	c, p, err := m.selected(in, InspectRevision)
	if err != nil {
		return RevisionView{}, err
	}
	var coverage *registry.RevocationCoverageError
	if err = m.runtime.Validate(ctx, p, *c); err != nil && !errors.As(err, &coverage) {
		return RevisionView{}, err
	}
	snap := m.runtime.snapshot()
	if snap == nil || snap.revision != p.Expected {
		return RevisionView{}, registry.ErrConflict
	}
	view, err := m.view(ctx, registry.Revision{Number: p.Expected.Number + 1, Candidate: p.Candidate}, visiblePolicies(c.Policies), c.Policies.Revocation, uuid.Nil)
	if err != nil {
		return RevisionView{}, err
	}
	admissible := coverage == nil
	view.Admissible = &admissible
	if coverage != nil {
		view.RevocationLosses = slices.Clone(coverage.Losses)
	}
	proposed := make(map[decision.Scope]decision.Policy, len(c.Policies.Certificates))
	for _, row := range c.Policies.Certificates {
		proposed[row.Scope] = row
	}
	if err = a.projectEnrollment(&view, snap, proposed, true); err != nil {
		return RevisionView{}, err
	}
	if err = snap.lists.checkPin(); err != nil {
		return RevisionView{}, err
	}
	return view, nil
}

func (m *IssuerAdministration) selected(in RevisionSelection, action RevisionAction) (*IssuerCandidate, RevisionPermit, error) {
	var zero RevisionPermit
	s := m.runtime.owner.store
	if in.Authority != s.AuthorityID() {
		return nil, zero, registry.ErrMissing
	}
	head, err := s.CurrentRevision()
	if err != nil {
		return nil, zero, err
	}
	if in.Epoch != s.Epoch() || in.Expected != head.Number {
		return nil, zero, registry.ErrConflict
	}
	if m.pending == nil || in.Candidate != m.pending.Activation.Candidate {
		return nil, zero, registry.ErrMissing
	}
	a := m.pending.Activation
	if a.Expected != head {
		return nil, zero, registry.ErrConflict
	}
	return m.pending, RevisionPermit{
		Action: action, Expected: head, Epoch: in.Epoch, Candidate: in.Candidate, Approval: a.Approval,
	}, nil
}

// Activate consumes the staged catalog only when ownership passed to the
// runtime. A nonzero status plus a cleanup error requires readback.
func (m *IssuerAdministration) Activate(ctx context.Context, in RevisionSelection) (RevisionStatus, error) {
	g, err := m.principal(ctx, true)
	if err != nil {
		return RevisionStatus{}, err
	}
	if !g.Activate {
		return RevisionStatus{}, ErrIssuerPermission
	}
	if !m.stage.TryLock() {
		return RevisionStatus{}, registry.ErrConflict
	}
	defer m.stage.Unlock()
	if status, found, err := m.completedActivation(ctx, in); found {
		return status, err
	}
	c, p, err := m.selected(in, ChangeRevision)
	if err != nil {
		if observed, found, readErr := m.completedActivation(ctx, in); found {
			return observed, readErr
		}
		return RevisionStatus{}, err
	}
	proposal, err := m.runtime.owner.store.LoadProposal(in.Candidate)
	if err != nil {
		return RevisionStatus{}, err
	}
	if proposal.Plan != nil {
		return RevisionStatus{}, ErrIssuerPermission
	}
	if err = m.checkTransition(g, c); err != nil {
		return RevisionStatus{}, err
	}
	status, err := m.runtime.Activate(ctx, p, *c)
	if err != nil && status.Revision.Number == 0 {
		if observed, found, readErr := m.completedActivation(ctx, in); found {
			return observed, readErr
		}
	}
	if status.Revision.Number != 0 {
		m.pending = nil
	}
	return status, err
}
