// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"github.com/google/uuid"
	"testing"
)

func TestRAIssueClosure(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, reserved := range []bool{false, true} {
			name := "before-reservation"
			if reserved {
				name = "after-reservation"
			}
			t.Run(name, func(t *testing.T) {
				d := selectionPair(t, engine)
				k := choice("continuity42")
				k.Protocol = RA
				a, err := d.g.AssignIssuer(t.Context(), d.s, d.head, k)
				must(t, err)
				r, _ := continuityLeafPlan(t, d.e1, 42, crlFirstURL)
				r.Protocol = RA
				r.Account, r.Order = Digest{}, Digest{}
				r.Revision = d.head.Number
				r.Publication = d.q.Spec.Issuers[0].CRLScope
				r.Assignment = a
				r.CSRHash = k.CSRHash
				r.Intent = k.Intent
				r.Principal = k.Principal
				r.RequestHash = k.RequestHash
				r.Provisioner = digest(k.Provisioner)
				var id uuid.UUID
				if reserved {
					id, err = d.s.Reserve(r)
					must(t, err)
				}
				for _, mutate := range []func(*Selection){
					func(s *Selection) { s.Principal = digest("foreign") },
					func(s *Selection) { s.Provisioner = "other" },
					func(s *Selection) { s.RequestHash = digest("changed") },
					func(s *Selection) { s.CSRHash = digest("changed"); s.SignedCSRHash = s.CSRHash },
				} {
					bad := k
					mutate(&bad)
					if _, err := d.g.SettleRAIssue(d.s, bad, a, r.Serial); err == nil {
						t.Fatal("unbound closure accepted")
					}
				}
				state, err := d.g.SettleRAIssue(d.s, k, a, r.Serial)
				must(t, err)
				if state != EffectRejected {
					t.Fatal("missing rejection", state)
				}
				again, err := d.g.SettleRAIssue(d.s, k, a, r.Serial)
				must(t, err)
				if again != state {
					t.Fatal("unstable closure")
				}
				if _, err = d.s.Reserve(r); err == nil {
					t.Fatal("reservation after terminal closure")
				}
				if reserved {
					observation, err := d.g.Observe(d.s, id)
					must(t, err)
					if observation.State != EffectRejected {
						t.Fatal("closed reservation still executable")
					}
				}
			})
		}
	})
}
