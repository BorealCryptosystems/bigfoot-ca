// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
)

// ErrRevisionRequired rejects unversioned mutations of a managed authority.
var ErrRevisionRequired = errors.New("an authorized issuer revision is required")

// RevisionAction is an independently authorized local operation. An
// authenticated administration adapter must never decode a permit from a
// remote request. Reopening checks the already committed revision only.
type RevisionAction uint8

const (
	InspectRevision RevisionAction = iota + 1
	PublishCandidate
	ChangeRevision
	ReopenRevision
	RepairPublication
	AdoptRevision
)

// RevisionPermit binds a local operator decision to exactly one operation
// and candidate. Approval identifies the authenticated approval record in
// the proposal. A different base, epoch or policy requires a new decision.
type RevisionPermit struct {
	Action    RevisionAction
	Approval  registry.Digest
	Candidate registry.Digest
	Expected  registry.Revision
	Epoch     uint64
}

// IssuerCandidate combines a prepared, immutable proposal with independently
// owned signer handles and its complete policy set. Signers in Activation
// must be nil. The catalog supplies them from the actual guarded handles.
// The caller retains the catalog on refusal or validation. Successful
// activation or reopening transfers exclusive ownership to IssuerRuntime.
type IssuerCandidate struct {
	// Only the local guided owner supplies these. Neither hook accepts remote paths.
	PreparePin func() error
	CommitPin  func(context.Context, registry.Revision) error
	Activation registry.Activation
	Keys       *issuers.Catalog
	Policies   IssuerPolicies
}

// RevisionStatus is the committed revision and the alerts due on that
// revision. A nonzero revision returned together with a cleanup error means
// the switch succeeded. Never replay an activation to retry cleanup.
type RevisionStatus struct {
	Revision registry.Revision
	Reviews  []ReviewAlert
}

// BindDistribution validates the listener assignment for every absolute
// location before publishing. It returns a bounded, local-only reader.
type BindDistribution func(*ScopedLists, []string) (ReadList, error)

type issuerSnapshot struct {
	publicRevocations []RevocationGrant
	publicRows        []decision.Policy
	deadline          time.Time
	reported          atomic.Uint32
	revision          registry.Revision
	lists             *ScopedLists
	certificates      map[decision.Scope]decision.Policy
	reviews           []ReviewAlert
}

type runtimeOwner struct {
	administration atomic.Pointer[IssuerAdministration]
	write          sync.Mutex
	current        atomic.Pointer[issuerSnapshot]
	closed         bool
	store          *registry.Store
	guard          *registry.Guard
	bind           BindDistribution
	lifetime       time.Duration
	adapters       map[string]provisioner.Type
}

// IssuerRuntime shares one owner across copies. Its writer lock serializes
// local changes only. The persistent comparison also protects against
// other coordinators and stale administrative requests.
type IssuerRuntime struct{ owner *runtimeOwner }

// NewIssuerRuntime starts closed to traffic. The caller retains the guard
// and store and must keep both open until the service and runtime stop.
// lifetime is a whole number of seconds and stays fixed across hot reloads.
// Supply the service provisioners to check adapter-specific coverage before
// preparing revisions. When omitted for offline assembly, Authority attachment
// binds and checks them before serving. A bound adapter set cannot be changed.
func NewIssuerRuntime(s *registry.Store, g *registry.Guard, lifetime time.Duration, bind BindDistribution, adapters ...provisioner.List) (*IssuerRuntime, error) {
	if s == nil || g == nil || lifetime <= 0 || lifetime%time.Second != 0 || bind == nil {
		return nil, registry.ErrInvalid
	}
	if len(adapters) > 1 {
		return nil, registry.ErrInvalid
	}
	r := &IssuerRuntime{owner: &runtimeOwner{store: s, guard: g, bind: bind, lifetime: lifetime}}
	if len(adapters) == 1 {
		if err := r.bindProvisioners(adapters[0]); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *IssuerRuntime) snapshot() *issuerSnapshot {
	if r == nil || r.owner == nil {
		return nil
	}
	return r.owner.current.Load()
}

func (s *issuerSnapshot) status(at time.Time) RevisionStatus {
	out := RevisionStatus{Revision: s.revision}
	for _, alert := range s.reviews {
		if !at.Before(alert.ReviewAt) {
			out.Reviews = append(out.Reviews, alert)
		}
	}
	// A read or a periodic refresh reports each newly due review once.
	// Nothing here changes the effective permissions.
	for count := uint32(len(out.Reviews)); ; {
		last := s.reported.Load()
		if count <= last {
			break
		}
		if s.reported.CompareAndSwap(last, count) {
			log.Printf("issuer revision %d has %d policy reviews due", s.revision.Number, count)
			break
		}
	}
	return out
}

// Current rechecks the persistent head before reporting the local snapshot.
// Review dates are advisory. Only an explicit end date terminates a grant.
func (r *IssuerRuntime) Current() (RevisionStatus, error) {
	snap := r.snapshot()
	if snap == nil {
		return RevisionStatus{}, registry.ErrMissing
	}
	if err := snap.lists.checkPin(); err != nil {
		return RevisionStatus{}, err
	}
	return snap.status(time.Now().UTC()), nil
}

func (o *runtimeOwner) prepare(ctx context.Context, permit RevisionPermit, c IssuerCandidate, action RevisionAction) (*issuerSnapshot, error) {
	if ctx == nil || c.Keys == nil || o.closed {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a := c.Activation
	if permit.Action != action || permit.Approval != a.Approval || permit.Expected != a.Expected ||
		permit.Candidate != a.Candidate || permit.Epoch != a.Epoch ||
		a.Authority != o.store.AuthorityID() || a.Epoch != o.store.Epoch() || a.Signers != nil {
		return nil, registry.ErrConflict
	}
	head, err := o.store.CurrentRevision()
	if err != nil {
		return nil, err
	}
	current := o.current.Load()
	if head != a.Expected || current != nil && (current.revision != head && action != AdoptRevision || current.lists.signers.SharesOwner(c.Keys)) {
		return nil, registry.ErrConflict
	}
	if action == ReopenRevision || action == RepairPublication {
		if current != nil || head.Candidate != a.Candidate {
			return nil, registry.ErrConflict
		}
	} else if action == AdoptRevision {
		if current == nil || head.Candidate != a.Candidate || current.revision.Number >= head.Number {
			return nil, registry.ErrConflict
		}
	} else if current == nil && head.Candidate != (registry.Digest{}) {
		return nil, registry.ErrConflict
	}
	p, err := o.store.LoadProposal(a.Candidate)
	if err != nil {
		return nil, err
	}
	if p.Approval != a.Approval || p.Policy != a.Policy ||
		action != ReopenRevision && action != RepairPublication && action != AdoptRevision && (p.Expected != head.Number || p.Previous != head.Candidate || p.Epoch != a.Epoch) {
		return nil, registry.ErrConflict
	}
	if action == AdoptRevision && (p.Expected != current.revision.Number || p.Previous != current.revision.Candidate || p.Epoch != a.Epoch) {
		return nil, registry.ErrConflict
	}
	at := time.Now().UTC()
	digest, err := c.Policies.Digest(at)
	if err != nil {
		return nil, err
	}
	if digest != p.Policy || c.Policies.LifetimeSeconds != uint64(o.lifetime/time.Second) {
		return nil, registry.ErrConflict
	}
	if err = checkIssuerPolicies(p.Spec, c.Policies, at); err != nil {
		return nil, err
	}
	if err := checkAdapterRevocation(o.adapters, c.Policies.Revocation); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c.Policies)
	if err != nil {
		return nil, registry.ErrInvalid
	}
	if err := o.store.CheckRevocationCoverage(ctx, a.Candidate, raw); err != nil {
		return nil, err
	}
	lists, err := o.buildLists(c, p, action)
	if err != nil {
		return nil, err
	}
	snap := &issuerSnapshot{
		lists: lists, certificates: make(map[decision.Scope]decision.Policy),
		publicRows: visiblePolicies(c.Policies), publicRevocations: visibleRevocations(c.Policies.Revocation),
	}
	for _, rule := range c.Policies.Publication {
		snap.addReview(rule.Policy)
	}
	for _, row := range c.Policies.Certificates {
		snap.certificates[row.Scope] = copyListPolicy(row)
		snap.addReview(row)
	}
	return snap, nil
}

func (snap *issuerSnapshot) addReview(row decision.Policy) {
	for _, e := range row.ExceptionGrants() {
		if (row.Exception != nil || row.Scope.Protocol == decision.Publisher) && !e.EndsAt.IsZero() && (snap.deadline.IsZero() || e.EndsAt.Before(snap.deadline)) {
			snap.deadline = e.EndsAt
		}
		snap.reviews = append(snap.reviews, ReviewAlert{Generation: e.Scope.Generation, Operation: e.Operation, ReviewAt: e.ReviewAt})
	}
}

// Validate checks the candidate without changing the active head or
// issuing certificates, reserving numbers or publishing a list.
func (r *IssuerRuntime) Validate(ctx context.Context, p RevisionPermit, c IssuerCandidate) error {
	if r == nil || r.owner == nil {
		return registry.ErrInvalid
	}
	o := r.owner
	if !o.write.TryLock() {
		return registry.ErrConflict
	}
	defer o.write.Unlock()
	snap, err := o.prepare(ctx, p, c, InspectRevision)
	if err != nil {
		return err
	}
	if !snap.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, snap.deadline)
		defer cancel()
	}
	raw, err := json.Marshal(c.Policies)
	if err != nil {
		return registry.ErrInvalid
	}
	c.Activation.PolicyDocument = raw
	return c.Keys.ValidateActivation(ctx, o.guard, o.store, c.Activation)
}

// Prepublish creates evidence only for the named, isolated new population.
// The store never grants an issuance right to the prepared candidate.
func (r *IssuerRuntime) Prepublish(ctx context.Context, p RevisionPermit, c IssuerCandidate, ref registry.Digest) error {
	if r == nil || r.owner == nil {
		return registry.ErrInvalid
	}
	o := r.owner
	if !o.write.TryLock() {
		return registry.ErrConflict
	}
	defer o.write.Unlock()
	snap, err := o.prepare(ctx, p, c, PublishCandidate)
	if err != nil {
		return err
	}
	if !snap.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, snap.deadline)
		defer cancel()
	}
	return snap.lists.Publish(ctx, ref)
}

// Activate rechecks readiness under the registry guard and changes the
// entire local selection only after the durable compare-and-swap.
func (r *IssuerRuntime) Activate(ctx context.Context, p RevisionPermit, c IssuerCandidate) (RevisionStatus, error) {
	return r.install(ctx, p, c, ChangeRevision)
}

// Reopen verifies the committed selection after restarting. It cannot
// activate an uncommitted plan, advance the revision or import an anchor.
func (r *IssuerRuntime) Reopen(ctx context.Context, p RevisionPermit, c IssuerCandidate) (RevisionStatus, error) {
	return r.install(ctx, p, c, ReopenRevision)
}

func (r *IssuerRuntime) install(ctx context.Context, p RevisionPermit, c IssuerCandidate, action RevisionAction) (RevisionStatus, error) {
	var zero RevisionStatus
	if r == nil || r.owner == nil {
		return zero, registry.ErrInvalid
	}
	o := r.owner
	if !o.write.TryLock() {
		return zero, registry.ErrConflict
	}
	defer o.write.Unlock()
	snap, err := o.prepare(ctx, p, c, action)
	if err != nil {
		return zero, err
	}
	if !snap.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, snap.deadline)
		defer cancel()
	}
	// Persist the exact document before making its revision visible. Old
	// orders need both this initial policy and the current one after restart.
	// A failed activation may leave inert evidence, never an active grant.
	raw, err := json.Marshal(c.Policies)
	if err != nil {
		return zero, registry.ErrInvalid
	}
	c.Activation.PolicyDocument = raw
	if action != AdoptRevision {
		racut.Mark("policy-writing")
		if err = o.store.StorePolicyDocument(c.Activation.Candidate, raw); err != nil {
			return zero, err
		}
	}
	if action == ReopenRevision || action == AdoptRevision {
		err = c.Keys.CheckCurrent(ctx, o.guard, o.store, c.Activation)
		snap.revision = p.Expected
	} else {
		if err = racut.Check(ctx, racut.PlanActivating); err != nil {
			return zero, err
		}
		snap.revision, err = c.Keys.Activate(ctx, o.guard, o.store, c.Activation)
	}
	if err != nil {
		return zero, err
	}
	if c.CommitPin != nil {
		if action == ChangeRevision {
			if err = racut.Check(ctx, racut.PlanCommitted); err != nil {
				return zero, errors.Join(registry.ErrUncertain, err)
			}
		}
		if err = c.CommitPin(ctx, snap.revision); err != nil {
			return zero, errors.Join(registry.ErrUncertain, err)
		}
	}
	snap.lists.pinned = snap.revision
	old := o.current.Swap(snap)
	status := snap.status(time.Now().UTC())
	if old != nil {
		if err := old.lists.signers.Close(); err != nil {
			return status, errors.Join(issuers.ErrClose, err)
		}
	}
	if action == ChangeRevision {
		if err = racut.Check(ctx, racut.PlanPinned); err != nil {
			return status, errors.Join(registry.ErrUncertain, err)
		}
	}
	return status, nil
}

// Close releases the active catalog. Stop users of the service first.
// The persisted revision and operator-owned store remain intact.
func (r *IssuerRuntime) Close() error {
	if r == nil || r.owner == nil {
		return registry.ErrInvalid
	}
	o := r.owner
	o.write.Lock()
	if o.closed {
		o.write.Unlock()
		return nil
	}
	o.closed = true
	old := o.current.Swap(nil)
	management := o.administration.Load()
	o.write.Unlock()
	var err error
	if management != nil {
		err = management.Withdraw()
	}
	if old != nil {
		err = errors.Join(err, old.lists.signers.Close())
	}
	return err
}

// Repair verifies the committed catalog at cold start and refreshes only
// missing, pending or stale lists. A staged DER is read back without another
// signature. An interrupted publication retains its consumed number; a fresh
// publication uses a new number and never retries the uncertain signature.
// This operation neither opens traffic nor assumes ownership of the catalog.
func (r *IssuerRuntime) Repair(ctx context.Context, p RevisionPermit, c IssuerCandidate) error {
	if r == nil || r.owner == nil {
		return registry.ErrInvalid
	}
	o := r.owner
	if !o.write.TryLock() {
		return registry.ErrConflict
	}
	defer o.write.Unlock()
	snap, err := o.prepare(ctx, p, c, RepairPublication)
	if err != nil {
		return err
	}
	if !snap.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, snap.deadline)
		defer cancel()
	}
	if err = c.Keys.CheckPublisher(ctx, o.guard, o.store, c.Activation); err != nil {
		return err
	}
	snap.lists.pinned = p.Expected
	return snap.lists.Refresh(ctx, false)
}
