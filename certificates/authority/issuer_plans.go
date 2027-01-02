// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

// Only public material crosses the administrative boundary. File references,
// provider options, trust decisions and grants belong to the local operator.
type IssuerPlanRequest struct {
	SameDN            bool   `json:"sameDN,omitempty"`
	Name              string `json:"name"`
	Action            string `json:"action"`
	Provisioner       string `json:"provisioner,omitempty"`
	Population        string `json:"population,omitempty"`
	From              string `json:"from,omitempty"`
	To                string `json:"to,omitempty"`
	Root              string `json:"root,omitempty"`
	KeyAlias          string `json:"keyAlias,omitempty"`
	KeyType           string `json:"keyType,omitempty"`
	Subject           string `json:"subject,omitempty"`
	DistributionPoint string `json:"distributionPoint,omitempty"`
	ParentMaxAge      uint64 `json:"parentMaxAge,omitempty"`
	Retain            string `json:"retain,omitempty"`
	Certificates      string `json:"certificates,omitempty"`
	Commitments       string `json:"commitments,omitempty"`
	Publication       string `json:"publication,omitempty"`
}

type IssuerPlanImport struct {
	Name       string   `json:"name"`
	Version    uint64   `json:"version"`
	Chain      [][]byte `json:"chain"`
	Continuity []byte   `json:"continuity,omitempty"`
	ParentCRL  []byte   `json:"parentCRL"`
}
type IssuerPlanApproval struct {
	Name        string `json:"name"`
	Version     uint64 `json:"version"`
	Transfer    []byte `json:"transfer,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

// The transfer contains reports only. Allow for Base64 framing of a
// registry record without admitting chain-sized payloads on apply.
const IssuerPlanApplyLimit = 2 * registry.MaxRecordBytes

const IssuerPlanImportLimit = 2 * (composite.MaxTransportPEMBundleBytes + composite.MaxCompositeCRLDERBytes)

type IssuerPlanView struct {
	Rehearsal     []byte                       `json:"rehearsal,omitempty"`
	DraftCRL      []byte                       `json:"draftCRL,omitempty"`
	Authorization string                       `json:"authorization,omitempty"`
	Evidence      string                       `json:"evidenceSHA256,omitempty"`
	Decision      string                       `json:"approvalSHA256,omitempty"`
	Required      *registry.ReplicaRequirement `json:"requiredReplicas,omitempty"`
	LocalReplica  string                       `json:"localReplica,omitempty"`
	Obligations   []registry.PlanObligation    `json:"currentLocalObligations,omitempty"`

	Name        string            `json:"name"`
	ID          uuid.UUID         `json:"id"`
	Version     uint64            `json:"version"`
	Authority   uuid.UUID         `json:"authority"`
	Epoch       uint64            `json:"epoch"`
	Base        uint64            `json:"base"`
	Previous    string            `json:"previous"`
	State       string            `json:"state"`
	Intent      IssuerPlanRequest `json:"intent"`
	Anchor      string            `json:"anchorSHA256,omitempty"`
	PublicKey   string            `json:"publicKeySHA256,omitempty"`
	CSR         []byte            `json:"csr,omitempty"`
	Before      *RevisionView     `json:"before,omitempty"`
	After       *RevisionView     `json:"after,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	Candidate   string            `json:"candidate,omitempty"`
	Revision    uint64            `json:"revision,omitempty"`
	Adopted     bool              `json:"adopted"`
}

// IssuerPlanCall has exactly one operation. The owner sets authorization,
// attribution and adapter identity after authentication, never from JSON.
type IssuerPlanCall struct {
	Lookup string
	Create *IssuerPlanRequest
	ID     uuid.UUID
	Import *IssuerPlanImport
	Apply  *IssuerPlanApproval
}
type IssuerPlanAccess struct {
	Actor   registry.Digest
	Grant   IssuerAdminGrant
	Resolve func(string) (provisioner.Interface, error)
}
type IssuerPlanExecutor func(context.Context, IssuerPlanAccess, IssuerPlanCall) (IssuerPlanView, error)

// AttachIssuerPlans installs the local owner once before serving requests.
func (m *IssuerAdministration) AttachIssuerPlans(fn IssuerPlanExecutor) error {
	if m == nil || fn == nil || !m.plans.CompareAndSwap(nil, &fn) {
		return registry.ErrConflict
	}
	return nil
}

func (a *Authority) ManageIssuerPlan(ctx context.Context, call IssuerPlanCall) (IssuerPlanView, error) {
	var zero IssuerPlanView
	m := a.IssuerAdministration()
	g, err := m.principal(ctx, true)
	if err != nil {
		return zero, err
	}
	execute := m.plans.Load()
	if execute == nil || !g.Read {
		return zero, ErrIssuerPermission
	}
	count := 0
	for _, set := range []bool{call.Lookup != "", call.Create != nil, call.Import != nil, call.Apply != nil} {
		if set {
			count++
		}
	}
	if count != 1 || (call.ID != uuid.Nil) != (call.Import != nil || call.Apply != nil) {
		return zero, registry.ErrInvalid
	}
	if call.Lookup == "" && !g.PreparePlan || call.Apply != nil && (!g.Validate || !g.Activate || !g.LoadPlan) {
		return zero, ErrIssuerPermission
	}
	return (*execute)(ctx, IssuerPlanAccess{g.actor(), g, a.LoadProvisionerByName}, call)
}

// ProjectPlan presents the same sanitized policy rows as the revision endpoint.
// An unapproved revision has no candidate digest.
func (m *IssuerAdministration) ProjectPlan(q registry.Proposal, policies IssuerPolicies) (RevisionView, error) {
	v := RevisionView{Authority: q.Authority, Epoch: q.Epoch, Revision: q.Expected + 1, Policy: fingerprintText(q.Policy), MaxPopulationPrincipals: q.Spec.PrincipalLimit(), Bindings: q.Spec.Bindings, Policies: visiblePolicies(policies), Revocation: visibleRevocations(policies.Revocation)}
	for _, i := range q.Spec.Issuers {
		chain, err := m.runtime.owner.store.LoadPath(i.Path)
		if err != nil {
			return RevisionView{}, err
		}
		entry := PublicIssuer{Generation: i.Path.Generation, State: i.State, Profile: i.Profile, Version: fingerprintText(i.Path.Version), Chain: fingerprintText(i.Path.Chain)}
		if i.CRLScope != (registry.Digest{}) {
			entry.Scope = fingerprintText(i.CRLScope)
		}
		for _, der := range chain.DER {
			entry.Certificates = append(entry.Certificates, fingerprintText(sha256.Sum256(der)))
		}
		v.Issuers = append(v.Issuers, entry)
	}
	return v, nil
}

type IssuerPlanChange struct {
	Action      string
	Provisioner string
	Adapter     provisioner.Type
	Population  string
	From, To    uuid.UUID
	New         *registry.IssuerSpec
	Retain      decision.Rights
	Closure     registry.Closure
}

// Build applies one intent to the authenticated base. A transfer retains
// historical revocation rights and cannot copy an exception to a new key.
func (x IssuerPlanChange) Build(base registry.Proposal, rules IssuerPolicies, at time.Time) (registry.Proposal, IssuerPolicies, error) {
	var zero registry.Proposal
	var none IssuerPolicies
	switch x.Action {
	case "restrict", "revocation-only", "retire":
		c := issuerLifecycle{generation: x.From, closure: x.Closure}
		switch x.Action {
		case "restrict":
			c.state = decision.Restricted
			c.residual = make(map[decision.Scope]decision.Rights)
			for _, row := range rules.Certificates {
				if row.Scope.Generation == x.From {
					c.residual[row.Scope] = x.Retain
				}
			}
		case "revocation-only":
			c.state = decision.RevocationOnly
		case "retire":
			c.state = decision.Retired
		}
		return c.successor(base, rules, at)
	}
	previous, err := base.Digest()
	if err != nil {
		return zero, none, err
	}
	if d, e := rules.Digest(at); e != nil || d != base.Policy {
		return zero, none, registry.ErrConflict
	}
	q := base
	q.Previous, q.Expected, q.Approval, q.Plan = previous, base.Expected+1, registry.Digest{}, nil
	change := bindingChange{Action: bindingAction(x.Action), Provisioner: x.Provisioner, Population: x.Population, From: x.From, To: x.To}
	index, err := change.resolve(base.Spec, x.Adapter)
	if err != nil {
		return zero, none, err
	}
	b := base.Spec.Bindings[index]
	source := x.From
	if source == uuid.Nil {
		source = b.Fixed
		if source == uuid.Nil {
			source = b.Default
		}
	}
	if x.New != nil {
		if x.New.Path.Generation != x.To {
			return zero, none, registry.ErrInvalid
		}
		q.Spec.Issuers = append(slices.Clone(base.Spec.Issuers), *x.New)
	}
	q.Spec, err = change.selection(q.Spec, x.Adapter)
	if err != nil {
		return zero, none, err
	}
	if x.New != nil {
		target := *x.New
		rows := slices.Clone(rules.Certificates)
		for _, row := range rules.Certificates {
			if row.Scope.Generation != source || row.Scope.Provisioner != x.Provisioner || row.Scope.Population != b.EffectivePopulation() {
				continue
			}
			next, e := successorPolicy(row, target)
			if e != nil {
				return zero, none, e
			}
			rows = append(rows, next)
		}
		if len(rows) == len(rules.Certificates) {
			return zero, none, registry.ErrConflict
		}
		rules.Certificates = rows
		grants := slices.Clone(rules.Revocation)
		for _, r := range rules.Revocation {
			scope := r.Policy.Scope
			if scope.Generation != source || scope.Provisioner != x.Provisioner || scope.Population != b.EffectivePopulation() {
				continue
			}
			r.Policy, err = successorPolicy(r.Policy, target)
			if err != nil {
				return zero, none, err
			}
			grants = append(grants, r)
		}
		rules.Revocation = grants
		lists := slices.Clone(rules.Publication)
		for _, r := range rules.Publication {
			if r.Policy.Scope.Generation != source {
				continue
			}
			r.Policy, err = successorPolicy(r.Policy, target)
			if err != nil {
				return zero, none, err
			}
			r.Scope = target.CRLScope
			lists = append(lists, r)
		}
		rules.Publication = lists
		if target.ContinuityFrom != uuid.Nil {
			if target.ContinuityFrom != source || x.Action != "move" {
				return zero, none, registry.ErrConflict
			}
			for i, v := range q.Spec.Issuers {
				if v.Path.Generation == source {
					if v.State != decision.Active && v.State != decision.Restricted {
						return zero, none, registry.ErrConflict
					}
					q.Spec.Issuers[i].State = decision.RevocationOnly
					if v.CRLScope == target.CRLScope {
						rules.Publication = slices.DeleteFunc(lists, func(row ListPolicy) bool { return row.Policy.Scope.Generation == source })
					}
				}
			}
			rules.Certificates = slices.DeleteFunc(rows, func(row decision.Policy) bool { return row.Scope.Generation == source })
			if registry.ValidateRevisionSpec(q.Spec) != nil {
				return zero, none, registry.ErrConflict
			}
		}
	}
	if err = x.CheckIssuance(q.Spec, rules, nil, at); err != nil {
		return zero, none, err
	}
	if err = checkIssuerPolicies(q.Spec, rules, at); err != nil {
		return zero, none, err
	}
	q.Policy, err = rules.Digest(at)
	return q, rules, err
}

// CheckNewIssuer verifies the target population and the previous selection
// before a service is allowed to reserve a plan or request a signature.
func (x IssuerPlanChange) CheckNewIssuer(spec registry.RevisionSpec) error {
	c := bindingChange{Action: bindingAction(x.Action), Provisioner: x.Provisioner, Population: x.Population, From: x.From}
	index, err := c.resolve(spec, x.Adapter)
	if err != nil {
		return err
	}
	b := spec.Bindings[index]
	switch c.Action {
	case moveIssuer:
		if c.From != uuid.Nil && (b.Fixed == c.From || slices.Contains(b.Allowed, c.From)) {
			return nil
		}
	case addIssuer:
		if x.Adapter == provisioner.TypeJWK && x.From == uuid.Nil {
			return nil
		}
	}
	return registry.ErrConflict
}

// ApplyIssuerPlan keeps candidates prepared on this node for shared adoption.
// The old activation endpoint cannot activate a guided candidate.
func (m *IssuerAdministration) ApplyIssuerPlan(ctx context.Context, c IssuerCandidate, scope registry.Digest) (bool, RevisionStatus, error) {
	var zero RevisionStatus
	g, err := m.principal(ctx, true)
	if err != nil {
		return false, zero, err
	}
	if !g.Read || !g.PreparePlan || !g.LoadPlan || !g.Validate || !g.Activate || scope != (registry.Digest{}) && !g.PublishPlan {
		return false, zero, ErrIssuerPermission
	}
	if !m.stage.TryLock() {
		return false, zero, registry.ErrConflict
	}
	defer m.stage.Unlock()
	if m.pending != nil && m.pending.Activation.Candidate != c.Activation.Candidate {
		// A corrected import supersedes a waiting version on the same base.
		// Keep unrelated, offline or already committed candidates untouched.
		store := m.runtime.owner.store
		old, err := store.LoadProposal(m.pending.Activation.Candidate)
		if err != nil {
			return false, zero, err
		}
		next, err := store.LoadProposal(c.Activation.Candidate)
		if err != nil {
			return false, zero, err
		}
		if old.Plan == nil || next.Plan == nil || old.Plan.ID != next.Plan.ID || old.Plan.Version >= next.Plan.Version || m.pending.Activation.Expected != c.Activation.Expected {
			return false, zero, registry.ErrConflict
		}
	}
	if err = m.checkTransition(g, &c); err != nil {
		return false, zero, err
	}
	if c.PreparePin == nil || c.CommitPin == nil {
		return false, zero, registry.ErrInvalid
	}
	racut.Mark("intent-writing")
	if err := c.PreparePin(); err != nil {
		return false, zero, err
	}
	racut.Mark("intent-written")
	a := c.Activation
	p := RevisionPermit{Action: PublishCandidate, Expected: a.Expected, Candidate: a.Candidate, Epoch: a.Epoch, Approval: a.Approval}
	if scope != (registry.Digest{}) {
		publish, err := m.runtime.owner.store.NeedsPlanPublication(scope, a.Candidate)
		if err != nil {
			return false, zero, err
		}
		if publish {
			racut.Mark("before-prepublication")
			if err = m.runtime.Prepublish(ctx, p, c, scope); err != nil {
				return false, zero, err
			}
		}
	}
	racut.Mark("publication-checked")
	// A protected draft must first be checked by the designated clients.
	if scope != (registry.Digest{}) && len(c.Activation.Continuity) == 0 {
		q, e := m.runtime.owner.store.LoadProposal(a.Candidate)
		if e != nil {
			return false, zero, e
		}
		for _, v := range q.Spec.Issuers {
			if v.CRLScope == scope && v.ContinuityFrom != uuid.Nil && v.State == decision.Active {
				return false, zero, nil
			}
		}
	}
	p.Action = InspectRevision
	if err = m.runtime.Validate(ctx, p, c); err != nil {
		return false, zero, err
	}
	if m.pending != nil {
		old := m.pending
		m.pending = nil
		if err = old.Keys.Close(); err != nil {
			return false, zero, err
		}
	}
	m.pending = &c
	p.Action = ChangeRevision
	status, err := m.runtime.Activate(ctx, p, c)
	if status.Revision.Number != 0 {
		m.pending = nil
		return true, status, err
	}
	owner := m.runtime.owner
	if !owner.guard.Shared() {
		head, observeErr := owner.store.CurrentRevision()
		if observeErr != nil || head.Candidate == a.Candidate {
			return true, status, errors.Join(err, observeErr, registry.ErrUncertain)
		}
	}
	if owner.guard.Shared() {
		if errors.Is(err, registry.ErrWaitingReplicas) {
			return true, status, err
		}
		if releaseErr := owner.guard.WithdrawPlanConfirmation(owner.store, a.Candidate); releaseErr != nil {
			// Commit may have won the race. Preserve the catalog for adoption.
			return true, status, errors.Join(err, releaseErr)
		}
	}
	m.pending = nil
	return false, zero, err
}
