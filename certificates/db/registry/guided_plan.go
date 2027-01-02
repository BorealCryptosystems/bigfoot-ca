// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// PlanReference is present only for a guided candidate. Version zero denotes
// an initial reservation and can never appear in a proposal.
type PlanReference struct {
	ID      uuid.UUID
	Version uint64
}

// PlanRequest binds the resolved public intention, not a provider location.
// Intent names the canonical operator inputs. The service keeps the public
// enrollment under the plan ID and resolves local custody independently.
type PlanRequest struct {
	Alias     string
	Authority uuid.UUID
	Epoch     uint64
	Base      Revision
	Intent    Digest
	Payload   string `json:",omitempty"`
}

type planReservation struct {
	ID      uuid.UUID
	Request PlanRequest
	Creator Digest
}

type planAttribution struct {
	Fingerprint Digest
	Actor       Digest
	Candidate   Digest
}

// GuidedPlan is internal to the trusted administration owner. Public views
// must omit operator attribution and convert digests to lowercase hex.
type GuidedPlan struct {
	Reference   PlanReference
	Request     PlanRequest
	Evidence    Digest
	Proposal    Proposal
	Fingerprint Digest
	Candidate   Digest
	Receipt     Revision
}

func (r PlanRequest) validPayload() bool {
	return r.Payload == "" || json.Valid([]byte(r.Payload)) && sha256.Sum256([]byte(r.Payload)) == r.Intent
}

// PlanPolicy returns the exact public policy reviewed for this plan version.
func (s *Store) PlanPolicy(plan GuidedPlan) ([]byte, error) {
	var raw []byte
	err := s.run(false, func(tx transaction) error {
		v, err := s.guidedPlan(tx, plan.Reference.ID)
		if err != nil {
			return err
		}
		if v.Reference != plan.Reference || v.Fingerprint != plan.Fingerprint || !present(v.Fingerprint) {
			return ErrConflict
		}
		raw, err = objectBytes(tx, s.config.index("plan-policy", v.Proposal.Policy[:]))
		if err != nil {
			return err
		}
		hash, err := PolicyDocumentDigest(raw)
		if err != nil || hash != v.Proposal.Policy {
			return ErrStore
		}
		return nil
	})
	return raw, err
}

// PlanScope retrieves the existing exact scope after a repeated import.
func (s *Store) PlanScope(scope CRLScope) (Digest, error) {
	ref, err := scope.reference(s.config)
	if err != nil {
		return Digest{}, err
	}
	status, err := s.CRLStatus(ref)
	if err == ErrMissing {
		return s.RegisterCRLScope(scope)
	}
	if err != nil {
		return Digest{}, err
	}
	if status.Policy.Owner != scope.Owner || status.Policy.IDP != scope.IDP || !slices.Equal(status.Policy.Aliases, scope.Aliases) {
		return Digest{}, ErrConflict
	}
	return ref, nil
}

func validPlanAlias(alias string) bool {
	if !validProvisioner(alias) || alias == "." || alias == ".." {
		return false
	}
	for _, c := range alias {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.", c)) {
			return false
		}
	}
	return true
}

func (s *Store) planBase(tx transaction, req PlanRequest) (Proposal, error) {
	if s.importing || req.Authority != s.AuthorityID() || req.Epoch != s.Epoch() || !present(req.Base.Candidate) {
		return Proposal{}, ErrConflict
	}
	head, p, err := s.active(tx)
	if err != nil {
		return Proposal{}, err
	}
	if head != req.Base {
		return Proposal{}, ErrConflict
	}
	return p, nil
}

// ReservePlan assigns an operation before enrollment. A second request must
// match the complete intention and base, even if it uses the same alias.
func (s *Store) ReservePlan(ctx context.Context, req PlanRequest, actor Digest) (GuidedPlan, error) {
	if !req.validPayload() || s == nil || ctx == nil || !validPlanAlias(req.Alias) || !present(req.Intent) || !present(actor) || !validCounter(req.Base.Number) {
		return GuidedPlan{}, ErrInvalid
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return GuidedPlan{}, ErrStore
	}
	reservation, err := s.stageJSON(ctx, planReservation{id, req, actor})
	if err != nil {
		return GuidedPlan{}, err
	}
	var plan GuidedPlan
	err = s.decision(ctx, func(tx transaction) error {
		key := s.config.index("plan-alias", []byte(req.Alias))
		prior, err := read[uuid.UUID](tx, key)
		if err == nil {
			plan, err = s.guidedPlan(tx, prior)
			if err != nil {
				return err
			}
			if plan.Request != req {
				return ErrConflict
			}
			return nil
		}
		if err != ErrMissing {
			return err
		}
		if _, err = s.planBase(tx, req); err != nil {
			return err
		}
		if err = insert(tx, key, id); err != nil {
			return err
		}
		if err = reservation.publish(tx, s.config.index("plan-request", id[:])); err != nil {
			return err
		}
		if err = insert(tx, s.config.index("plan-head", id[:]), uint64(0)); err != nil {
			return err
		}
		plan = GuidedPlan{Reference: PlanReference{ID: id}, Request: req}
		return ctx.Err()
	})
	if err != nil {
		return GuidedPlan{}, err
	}
	return plan, nil
}

// LookupPlan resolves a name for inspection only. A mutation always needs
// the durable ID and version, not just the display name.
func (s *Store) LookupPlan(alias string) (GuidedPlan, error) {
	if s == nil || !validPlanAlias(alias) {
		return GuidedPlan{}, ErrInvalid
	}
	var plan GuidedPlan
	err := s.run(false, func(tx transaction) error {
		id, err := read[uuid.UUID](tx, s.config.index("plan-alias", []byte(alias)))
		if err != nil {
			return err
		}
		plan, err = s.guidedPlan(tx, id)
		if err == nil && plan.Request.Alias != alias {
			return ErrStore
		}
		return err
	})
	if err != nil {
		return GuidedPlan{}, err
	}
	return plan, nil
}

// Keep the review projection independent of Proposal's methods and tags.
// Structural conversion in both directions makes a new proposal field a
// compile-time decision about the versioned codec. The wire vectors also
// pin all nested types, their ordering and the encoding of empty lists.
type reviewProposalV1 struct {
	Plan         *PlanReference      `json:",omitempty"`
	Replicas     *ReplicaRequirement `json:",omitempty"`
	Authority    uuid.UUID
	Epoch        uint64
	Expected     uint64
	Previous     Digest
	Policy       Digest
	Approval     Digest
	Participants []uuid.UUID
	Spec         RevisionSpec
	Reversible   []uuid.UUID
	Closures     []Closure
}

type planContent struct {
	Request  PlanRequest
	Evidence Digest
	Proposed reviewProposalV1
}

func (v planContent) fingerprint() (Digest, error) {
	q := Proposal(v.Proposed)
	if q.Plan == nil || !present(v.Evidence) || present(q.Approval) ||
		q.Authority != v.Request.Authority || q.Epoch != v.Request.Epoch ||
		q.Expected != v.Request.Base.Number || q.Previous != v.Request.Base.Candidate {
		return Digest{}, ErrInvalid
	}
	// Validate the proposal structurally without making a placeholder
	// authorization part of its encoding or persisting it.
	if err := q.validate(false); err != nil {
		return Digest{}, err
	}
	return hashJSON("bigfoot/issuer-plan/v1\x00", v)
}

func planApproval(fingerprint, actor Digest) Digest {
	raw := append([]byte("bigfoot/issuer-plan-approval/v1\x00"), fingerprint[:]...)
	return sha256.Sum256(append(raw, actor[:]...))
}

func (s *Store) guidedPlan(tx transaction, id uuid.UUID) (GuidedPlan, error) {
	if !validID(id) {
		return GuidedPlan{}, ErrInvalid
	}
	idx := s.config.index
	reservation, err := readObject[planReservation](tx, idx("plan-request", id[:]))
	if err != nil {
		return GuidedPlan{}, err
	}
	req := reservation.Request
	if !req.validPayload() || reservation.ID != id || !present(reservation.Creator) || !validPlanAlias(req.Alias) || req.Authority != s.AuthorityID() || !present(req.Intent) || !validCounter(req.Base.Number) || !present(req.Base.Candidate) || !validCounter(req.Epoch) {
		return GuidedPlan{}, ErrStore
	}
	mapped, err := read[uuid.UUID](tx, idx("plan-alias", []byte(req.Alias)))
	if err != nil || mapped != id {
		return GuidedPlan{}, ErrStore
	}
	version, err := read[uint64](tx, idx("plan-head", id[:]))
	if err != nil || version != 0 && !validCounter(version) {
		return GuidedPlan{}, ErrStore
	}
	result := GuidedPlan{Reference: PlanReference{id, version}, Request: req}
	if requireAbsent(tx, idx("plan-content", id[:], number(version+1))) != nil {
		return GuidedPlan{}, ErrStore
	}
	if version == 0 {
		return result, nil
	}
	content, err := readObject[planContent](tx, idx("plan-content", id[:], number(version)))
	if err != nil || content.Request != req || content.Proposed.Plan == nil || *content.Proposed.Plan != result.Reference {
		return GuidedPlan{}, ErrStore
	}
	fp, err := content.fingerprint()
	if err != nil {
		return GuidedPlan{}, ErrStore
	}
	result.Fingerprint, result.Evidence, result.Proposal = fp, content.Evidence, Proposal(content.Proposed)
	a, err := read[planAttribution](tx, idx("plan-approval", id[:], number(version)))
	if err == ErrMissing {
		return result, nil
	}
	if err != nil || a.Fingerprint != fp || !present(a.Actor) {
		return GuidedPlan{}, ErrStore
	}
	result.Proposal.Approval = planApproval(fp, a.Actor)
	ref, err := result.Proposal.Digest()
	if err != nil || ref != a.Candidate {
		return GuidedPlan{}, ErrStore
	}
	result.Candidate = ref
	// Observe the exact historical successor, never move the active pointer.
	n := req.Base.Number + 1
	activated, err := read[Digest](tx, idx("activation", number(n)))
	if err == ErrMissing {
		return result, nil
	}
	if err != nil {
		return GuidedPlan{}, err
	}
	if activated == ref {
		revision := Revision{Number: n, Candidate: ref}
		record, err := s.activationRecord(tx, revision)
		if err != nil || record.Epoch != req.Epoch {
			return GuidedPlan{}, ErrStore
		}
		if _, err = s.proposal(tx, ref); err != nil {
			return GuidedPlan{}, ErrStore
		}
		result.Receipt = revision
	}
	return result, nil
}

// FinalizePlan records an immutable review version. A retry of an identical
// version can retrieve its result. A stale writer cannot replace a newer import.
func (s *Store) FinalizePlan(ctx context.Context, expected PlanReference, proposal Proposal, evidence Digest) (GuidedPlan, error) {
	return s.FinalizePlanDocument(ctx, expected, proposal, evidence, nil)
}

// FinalizePlanDocument stores the verified policy atomically with the version.
func (s *Store) FinalizePlanDocument(ctx context.Context, expected PlanReference, proposal Proposal, evidence Digest, raw []byte) (GuidedPlan, error) {
	if raw != nil {
		d, err := PolicyDocumentDigest(raw)
		if err != nil || d != proposal.Policy {
			return GuidedPlan{}, ErrInvalid
		}
	}
	if s == nil || ctx == nil || proposal.Plan != nil || present(proposal.Approval) || !validCounter(expected.Version+1) {
		return GuidedPlan{}, ErrInvalid
	}
	// Prepare immutable pages outside the decision. The transaction
	// checks the request, version and exact fingerprint a second time.
	var inspected planContent
	next := PlanReference{expected.ID, expected.Version + 1}
	err := s.run(false, func(tx transaction) error {
		current, err := s.guidedPlan(tx, expected.ID)
		if err != nil {
			return err
		}
		if current.Reference.Version != expected.Version && current.Reference.Version != next.Version {
			return ErrConflict
		}
		inspected = planContent{Request: current.Request, Evidence: evidence, Proposed: reviewProposalV1(proposal.clone())}
		inspected.Proposed.Plan = &next
		return nil
	})
	if err != nil {
		return GuidedPlan{}, err
	}
	fingerprint, err := inspected.fingerprint()
	if err != nil {
		return GuidedPlan{}, err
	}
	content, err := s.stageJSON(ctx, inspected)
	if err != nil {
		return GuidedPlan{}, err
	}
	var policy *preparedObject
	if raw != nil {
		policy, err = s.stageBytes(ctx, raw)
		if err != nil {
			return GuidedPlan{}, content.finish(err)
		}
	}
	var result GuidedPlan
	err = s.decision(ctx, func(tx transaction) error {
		current, err := s.guidedPlan(tx, expected.ID)
		if err != nil {
			return err
		}
		if current.Reference.Version != expected.Version && current.Reference.Version != expected.Version+1 {
			return ErrConflict
		}
		v := planContent{Request: current.Request, Evidence: evidence, Proposed: reviewProposalV1(proposal)}
		if current.Reference.Version > 0 {
			v.Proposed.Plan = &current.Reference
			fp, err := v.fingerprint()
			if err != nil {
				return err
			}
			if fp == current.Fingerprint {
				result = current
				return nil
			}
		}
		if current.Reference != expected || present(current.Receipt.Candidate) {
			return ErrConflict
		}
		prior, err := s.planBase(tx, current.Request)
		if err != nil {
			return err
		}
		v.Proposed.Plan = &next
		check, err := v.fingerprint()
		if err != nil || check != fingerprint {
			return ErrConflict
		}
		if !slices.Contains(proposal.Participants, s.config.Site.Domain) || proposal.transition(prior) != nil {
			return ErrConflict
		}
		if current.Request.Payload != "" && raw == nil {
			return ErrInvalid
		}
		if raw != nil {
			if err = policy.publish(tx, s.config.index("plan-policy", proposal.Policy[:])); err != nil {
				return err
			}
		}
		key := s.config.index("plan-content", next.ID[:], number(next.Version))
		if err = requireAbsent(tx, key); err != nil {
			return err
		}
		if err = content.publish(tx, key); err != nil {
			return err
		}
		if err = write(tx, s.config.index("plan-head", next.ID[:]), next.Version); err != nil {
			return err
		}
		result, err = s.guidedPlan(tx, next.ID)
		return err
	})
	if err != nil {
		return GuidedPlan{}, err
	}
	return result, nil
}

// ApprovePlan records the first authenticated attribution. The caller must
// check its own rights on every invocation, including a replay.
func (s *Store) ApprovePlan(ctx context.Context, expected PlanReference, fp, actor Digest) (GuidedPlan, error) {
	if s == nil || ctx == nil || !present(fp) || !present(actor) || !validCounter(expected.Version) {
		return GuidedPlan{}, ErrInvalid
	}
	var result GuidedPlan
	err := s.decision(ctx, func(tx transaction) error {
		current, err := s.guidedPlan(tx, expected.ID)
		if err != nil {
			return err
		}
		if current.Reference != expected || current.Fingerprint != fp {
			return ErrConflict
		}
		if present(current.Receipt.Candidate) {
			result = current
			return nil
		}
		if _, err = s.planBase(tx, current.Request); err != nil {
			return err
		}
		if present(current.Candidate) {
			result = current
			return nil
		}
		q := current.Proposal
		q.Approval = planApproval(fp, actor)
		ref, err := q.Digest()
		if err != nil {
			return err
		}
		if err = insert(tx, s.config.index("plan-approval", expected.ID[:], number(expected.Version)), planAttribution{fp, actor, ref}); err != nil {
			return err
		}
		result, err = s.guidedPlan(tx, expected.ID)
		return err
	})
	if err != nil {
		return GuidedPlan{}, err
	}
	return result, nil
}

// NeedsPlanPublication never transfers a publication to a new candidate.
// A corrected import requires its own reservation and readback. The CRL
// guard rechecks the plan and the next number before the signature.
func (s *Store) NeedsPlanPublication(scope, candidate Digest) (bool, error) {
	var publish bool
	err := s.run(false, func(tx transaction) error {
		q, err := s.proposal(tx, candidate)
		if err != nil {
			return err
		}
		if q.Plan == nil || q.issuer(q.Plan.ID).CRLScope != scope {
			return ErrConflict
		}
		if err = s.checkPlanVersion(tx, q, candidate); err != nil {
			return err
		}
		if target := q.issuer(q.Plan.ID); target.ContinuityFrom != uuid.Nil {
			if err := s.recheckContinuity(tx, target.Path, target.ContinuityFrom, scope, candidate, s.now().UTC()); err != nil {
				return err
			}
			v, err := read[continuityReceipt](tx, s.config.index("continuity", target.Path.Generation[:], candidate[:]))
			if err != nil {
				return err
			}
			h, err := s.continuityStatus(tx, v)
			if err != nil {
				return err
			}
			publish = !present(h.Published.Authorization)
			return nil
		}
		h, err := s.crlHead(tx, scope)
		if err != nil {
			return err
		}
		key := s.config.index("prepublication", scope[:])
		if h.Reserved == "" {
			publish = true
			return requireAbsent(tx, key)
		}
		if h.Pending != nil || h.Published.Number != h.Reserved {
			return ErrConflict
		}
		previous, err := read[Digest](tx, key)
		if err != nil {
			return err
		}
		if previous == candidate {
			return nil
		}
		prior, err := s.proposal(tx, previous)
		if err != nil {
			return err
		}
		if prior.Plan == nil || prior.Plan.ID != q.Plan.ID || prior.Plan.Version >= q.Plan.Version || prior.Previous != q.Previous || prior.issuer(q.Plan.ID).CRLScope != scope {
			return ErrConflict
		}
		publish = true
		return nil
	})
	return publish && err == nil, err
}

func (s *Store) checkPlanVersion(tx transaction, q Proposal, ref Digest) error {
	if q.Plan == nil {
		return nil
	}
	plan, err := s.guidedPlan(tx, q.Plan.ID)
	if err != nil {
		return err
	}
	if plan.Reference != *q.Plan || !present(plan.Candidate) || plan.Candidate != ref || plan.Proposal.Approval != q.Approval {
		return ErrConflict
	}
	// A replacement of the parent evidence must invalidate the reviewed
	// content even when it races with activation on a different replica.
	if plan.Request.Payload != "" {
		for _, issuer := range q.Spec.Issuers {
			if issuer.Path.Generation != plan.Reference.ID {
				continue
			}
			evidence, err := read[ParentEvidence](tx, s.config.index("parent-status", issuer.Path.Version[:]))
			if err != nil {
				return err
			}
			binding := evidence.Fingerprint
			if issuer.ContinuityFrom != uuid.Nil {
				v, e := read[continuityReceipt](tx, s.config.index("continuity", issuer.Path.Generation[:], ref[:]))
				if e != nil || !present(v.Request) || v.Parent != binding || v.Target != issuer.Path || v.Candidate != ref {
					return ErrConflict
				}
				binding = sha256.Sum256(append(binding[:], v.Request[:]...))
			}
			if binding != plan.Evidence {
				return ErrConflict
			}
		}
	}
	return nil
}
