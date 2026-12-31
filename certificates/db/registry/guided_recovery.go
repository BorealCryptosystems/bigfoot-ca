// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "context"

// CommittedSuccessor verifies one immutable link, including its authenticated
// approval and receipt. A caller traverses only to a previously observed head
// and rechecks that head before using the result. No signer is opened here.
func (s *Store) CommittedSuccessor(ctx context.Context, base Revision) (GuidedPlan, error) {
	if s == nil || ctx == nil || !validCounter(base.Number) || !present(base.Candidate) || !validCounter(base.Number+1) {
		return GuidedPlan{}, ErrInvalid
	}
	var result GuidedPlan
	err := s.run(false, func(tx transaction) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		idx := s.config.index
		prior, err := read[Digest](tx, idx("activation", number(base.Number)))
		if err != nil || prior != base.Candidate {
			return ErrConflict
		}
		next, err := read[Digest](tx, idx("activation", number(base.Number+1)))
		if err != nil {
			return err
		}
		q, err := s.proposal(tx, next)
		if err != nil || q.Plan == nil || q.Expected != base.Number || q.Previous != base.Candidate || q.Epoch != s.Epoch() {
			return ErrConflict
		}
		plan, err := s.guidedPlan(tx, q.Plan.ID)
		if err != nil {
			return err
		}
		if plan.Reference != *q.Plan || plan.Request.Base != base || plan.Receipt != (Revision{Number: base.Number + 1, Candidate: next}) || plan.Candidate != next || plan.Proposal.Approval != q.Approval {
			return ErrConflict
		}
		result = plan
		return ctx.Err()
	})
	if err != nil {
		return GuidedPlan{}, err
	}
	return result, nil
}
