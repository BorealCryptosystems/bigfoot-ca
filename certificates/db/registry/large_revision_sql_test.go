// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/testutil"
)

// Two independently opened stores review and activate the same large
// proposal. The second store cannot obtain the document from process memory.
func TestIssuerLargeRevisionSQL(t *testing.T) {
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
			q := revisionInput(f, e.path)
			q.Replicas = &ReplicaRequirement{Members: []uuid.UUID{idA, idB}, MaxAgeSeconds: 300}
			q.Spec.MaxPopulationPrincipals = 50000
			q.Spec.Bindings[0].Principals = principalList(40000)
			q.Spec.Bindings[0].Population = "shared"
			candidate := activationInput(t, a, q, e)
			ctx := t.Context()
			must(t, ga.ConfirmReplica(ctx, a, candidate, ga.replicas[a]))
			before, err := b.CurrentRevision()
			must(t, err)
			if before != candidate.Expected {
				t.Fatal("partial revision visible")
			}
			must(t, gb.ConfirmReplica(ctx, b, candidate, gb.replicas[b]))
			head, err := gb.Activate(ctx, b, candidate)
			must(t, err)
			raw, err := json.Marshal(q)
			must(t, err)
			if len(raw) <= 4<<20 {
				t.Fatal("fixture did not exceed 4 MiB")
			}
			checkObjectSize(t, b, b.config.index("proposal", head.Candidate[:]), raw)
			for _, store := range []*Store{a, b, sharedPeer(t, target, f.c)} {
				current, err := store.CurrentRevision()
				must(t, err)
				if current != head {
					t.Fatal("inconsistent revision across replicas")
				}
				selected, err := store.LoadProposal(current.Candidate)
				must(t, err)
				if selected.Spec.PrincipalLimit() != 50000 {
					t.Fatal("identity limit lost")
				}
				for _, position := range []int{0, 20000, 39999} {
					principal := q.Spec.Bindings[0].Principals[position]
					binding, err := selected.ResolveBinding(ACME, "acme", principal)
					must(t, err)
					if binding.EffectivePopulation() != "shared" || binding.Principals[position] != principal {
						t.Fatal("misbound identity")
					}
				}
			}
		})
	}
}
