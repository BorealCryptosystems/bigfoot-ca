// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/testutil"
)

// The two owners have separate NoSQL connections and independent guards.
// Neither the draft nor its approval is transferred in process memory.
func TestGuidedPlanSQL(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			f, a := sharedFixture(t, target)
			e := guardIssuer(t, a, f)
			b := sharedPeer(t, target, f.c)
			idA, idB := uuid.New(), uuid.New()
			ga, err := NewSharedGuard([]*Store{a}, time.Second, 8, idA)
			must(t, err)
			gb, err := NewSharedGuard([]*Store{b}, time.Second, 8, idB)
			must(t, err)
			ctx := t.Context()
			q := revisionInput(f, e.path)
			q.Replicas = &ReplicaRequirement{Members: []uuid.UUID{idA, idB}, MaxAgeSeconds: 60}
			commit := func(q Proposal, owner *Store, g *Guard) Revision {
				t.Helper()
				candidate := activationInput(t, owner, q, e)
				must(t, ga.ConfirmReplica(ctx, a, candidate, ga.replicas[a]))
				must(t, gb.ConfirmReplica(ctx, b, candidate, gb.replicas[b]))
				if q.Plan != nil {
					must(t, ga.WithdrawPlanConfirmation(a, candidate.Candidate))
					if _, e := gb.Activate(ctx, b, candidate); !errors.Is(e, ErrWaitingReplicas) {
						t.Fatal("withdrawn readiness did not block activation", e)
					}
					must(t, ga.ConfirmReplica(ctx, a, candidate, ga.replicas[a]))
				}
				head, err := g.Activate(ctx, owner, candidate)
				must(t, err)
				if q.Plan != nil && !errors.Is(ga.WithdrawPlanConfirmation(a, candidate.Candidate), ErrConflict) {
					t.Fatal("committed readiness withdrawn")
				}
				return head
			}
			base := commit(q, a, ga)
			var first GuidedPlan
			for i, alias := range []string{"first", "second"} {
				left, right, g := a, b, ga
				if i == 1 {
					left, right, g = b, a, gb
				}
				req := PlanRequest{Alias: alias, Authority: left.AuthorityID(), Epoch: left.Epoch(), Base: base, Intent: digest(alias)}
				_, err := left.ReservePlan(ctx, req, digest("operator"))
				must(t, err)
				draft, err := right.LookupPlan(alias)
				must(t, err)
				q.Expected, q.Previous, q.Approval = base.Number, base.Candidate, Digest{}
				final, err := right.FinalizePlan(ctx, draft.Reference, q, digest("public evidence"))
				must(t, err)
				reviewed, err := left.LookupPlan(alias)
				must(t, err)
				if reviewed.Fingerprint != final.Fingerprint {
					t.Fatal("different plan on the other replica")
				}
				type result struct {
					p   GuidedPlan
					err error
				}
				done := make(chan result, 2)
				for _, s := range []*Store{left, right} {
					go func() {
						p, err := s.ApprovePlan(ctx, reviewed.Reference, reviewed.Fingerprint, digest("approver"))
						done <- result{p, err}
					}()
				}
				one, two := <-done, <-done
				must(t, one.err)
				must(t, two.err)
				if one.p.Candidate != two.p.Candidate || !present(one.p.Candidate) {
					t.Fatal("approval race produced divergent candidates")
				}
				base = commit(one.p.Proposal, left, g)
				observed, err := right.LookupPlan(alias)
				must(t, err)
				if observed.Receipt != base {
					t.Fatal("missing shared activation receipt")
				}
				if i == 0 {
					first = observed
				}
			}
			observed, err := b.ApprovePlan(ctx, first.Reference, first.Fingerprint, digest("other operator"))
			must(t, err)
			head, err := b.CurrentRevision()
			must(t, err)
			if head != base || observed.Receipt != first.Receipt || observed.Proposal.Approval != first.Proposal.Approval {
				t.Fatal("historical query modified the selected revision or the approval")
			}
		})
	}
}
