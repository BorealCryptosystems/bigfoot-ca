// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"encoding/json"
	"time"
)

// CheckHistoricalScope validates a predecessor against the committed
// selection and the sealed transfer chain, including its current owner.
func (s *Store) CheckHistoricalScope(v IssuerSpec, owner Path) error {
	return s.run(false, func(tx transaction) error {
		_, q, err := s.active(tx)
		if err != nil {
			return err
		}
		if q.issuer(v.Path.Generation) != v || q.issuer(owner.Generation).Path != owner {
			return ErrConflict
		}
		return s.revisionScope(tx, v)
	})
}

// PreviewContinuity binds the rehearsal to the exact next plan version and
// prospective approver. It writes neither an approval nor an enrollment.
func (s *Store) PreviewContinuity(plan GuidedPlan, q Proposal, evidence, actor Digest, req ContinuityRequest) (ContinuityProof, error) {
	var proof ContinuityProof
	if !present(actor) || !validCounter(plan.Reference.Version+1) || q.Plan != nil || present(q.Approval) {
		return proof, ErrInvalid
	}
	q.Plan = &PlanReference{plan.Reference.ID, plan.Reference.Version + 1}
	fp, err := (planContent{Request: plan.Request, Evidence: evidence, Proposed: reviewProposalV1(q)}).fingerprint()
	if err != nil {
		return proof, err
	}
	q.Approval = planApproval(fp, actor)
	proof.Candidate, err = q.Digest()
	if err != nil {
		return proof, err
	}
	proof.Operator = actor
	err = s.run(false, func(tx transaction) error {
		h, err := s.crlHead(tx, req.SourceScope)
		if err != nil || h.Policy.Owner != req.Source || h.Published.Number == "" {
			return ErrConflict
		}
		r, err := read[CRLReservation](tx, s.config.index("crl-reservation", h.Scope[:], []byte(h.Published.Number)))
		if err != nil {
			return err
		}
		chain, err := s.chain(tx, req.Source)
		if err != nil {
			return err
		}
		_, key, err := continuityCert(chain)
		if err != nil {
			return err
		}
		g, err := s.guard(tx, key)
		if err != nil {
			return err
		}
		proof.PreviousWriter = r.Producer
		proof.SourceChange = h.Change
		proof.SourceUses = g.Count
		return nil
	})
	return proof, err
}

// MatchPlanTransfer compares an activation retry to the committed mandate.
func (s *Store) MatchPlanTransfer(t ContinuityTransfer) error {
	return s.run(false, func(tx transaction) error {
		m, e := s.membership(tx, t.Target.Generation)
		if e != nil || m.Candidate != t.Candidate || m.Mandate != publicHash(t) {
			return ErrConflict
		}
		return nil
	})
}

// CheckPlanContinuity checks the attribution before consuming approval.
func (s *Store) CheckPlanContinuity(plan GuidedPlan, actor Digest, at time.Time) error {
	q := plan.Proposal
	if !present(plan.Candidate) {
		q.Approval = planApproval(plan.Fingerprint, actor)
	}
	ref, err := q.Digest()
	if err != nil {
		return err
	}
	v := q.issuer(plan.Reference.ID)
	return s.RecheckContinuity(v.Path, v.ContinuityFrom, v.CRLScope, ref, at)
}

// MatchContinuity checks a repeated import against the immutable receipt.
// A digest of the public request and parent CRL is already bound to the plan.
func (s *Store) MatchContinuity(target Path, proof ContinuityProof) error {
	leaf, list, parent := sha256.Sum256(proof.TrialLeaf), sha256.Sum256(proof.TrialCRL), sha256.Sum256(proof.ParentCRL)
	proof.TrialLeaf, proof.TrialCRL, proof.ParentCRL = nil, nil, nil
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > maxRecord {
		return ErrInvalid
	}
	return s.run(false, func(tx transaction) error {
		v, err := read[continuityReceipt](tx, s.config.index("continuity", target.Generation[:], proof.Candidate[:]))
		if err != nil {
			return err
		}
		if v.Target != target || v.TrialLeaf != leaf || v.TrialList != list || v.Parent != parent || v.Evidence != sha256.Sum256(raw) {
			return ErrConflict
		}
		return nil
	})
}

// ContinuityDraft returns only the immutable confirmed bytes for independent
// checks. It never changes the public CRL distribution pointer.
func (s *Store) ContinuityDraft(candidate Digest, target Path) ([]byte, Digest, error) {
	h, auth, err := s.ContinuityPublication(candidate, target)
	if err != nil || !present(auth) {
		return nil, Digest{}, err
	}
	var raw []byte
	err = s.run(false, func(tx transaction) error {
		var e error
		raw, e = s.loadList(tx, h.Published.Fingerprint)
		return e
	})
	if err != nil || sha256.Sum256(raw) != h.Published.Fingerprint {
		return nil, Digest{}, ErrStore
	}
	return raw, auth, nil
}
