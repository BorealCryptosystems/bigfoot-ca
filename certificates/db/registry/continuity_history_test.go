// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
)

func TestContinuityHistory(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		c := newContinuityCase(t, s, f, false)
		req, proof := c.req, c.proof
		h := crlRead(t, s, req.SourceScope)
		decision, err := s.Revocation(c.issued)
		must(t, err)
		r, body := continuityLeafPlan(t, c.source, 17, req.IDP)
		r.Publication = req.SourceScope
		id, err := s.Reserve(r)
		must(t, err)
		goodLeaf := sign(t, c.source, body)
		must(t, s.Complete(id, goodLeaf, clock()))
		if _, err := s.Revocation(id); err != ErrMissing {
			t.Fatal("unexpected decision for second leaf", err)
		}
		source, err := s.LoadPath(req.Source)
		must(t, err)
		target, err := s.continuityChain(req, clock())
		must(t, err)
		base := continuityReceipt{Source: req.Source, SourceScope: req.SourceScope, Checked: clock()}
		key, err := base.compareIssuers(source, target)
		must(t, err)
		old, err := continuityLeaf(source, c.oldLeaf, clock())
		must(t, err)
		good, err := continuityLeaf(source, goodLeaf, clock())
		must(t, err)

		// The publication gateway itself rejects contradictory lists. Exercise
		// the inventory's independent checks with real isolated signatures at
		// the published number, without replacing any confirmed evidence.
		check := func(t *testing.T, der []byte, listedOld, listedGood bool, visited uint64, want error) {
			t.Helper()
			first, err := old.CheckPublication(der, clock(), nil)
			must(t, err)
			second, err := good.CheckPublication(der, clock(), nil)
			must(t, err)
			if first.Number != h.Published.Number || second.Number != first.Number ||
				first.Present != listedOld || second.Present != listedGood {
				t.Fatal("unexpected signed population")
			}
			v := base
			sample, err := s.continuityHistory(&v, key, target, der, h, req.MaxUses)
			if err != want || v.Uses != 2 || v.Issuances != visited {
				t.Fatalf("inventory returned %v, uses=%d, visited=%d", err, v.Uses, v.Issuances)
			}
			if want == nil {
				if sample != sha256.Sum256(c.oldLeaf) || !present(v.Inventory) {
					t.Fatal("lost signed history")
				}
			} else if present(sample) {
				t.Fatal("failed history produced an eligible sample")
			}
			assertCRLProof(t, s, h, c.oldList)
		}
		t.Run("unrevoked", func(t *testing.T) {
			check(t, c.oldList, true, false, 2, nil)
		})
		initial := h
		initial.Reserved = ""
		t.Run("listed_without_decision", func(t *testing.T) {
			extra := CRLDecision{
				Serial:  r.Serial,
				Request: RevocationRequest{At: clock(), Reason: 3},
			}
			_, tbs := crlPlan(t, s, c.source, initial, []CRLDecision{decision, extra})
			check(t, sign(t, c.source, tbs), true, true, 2, ErrConflict)
		})
		t.Run("decision_without_entry", func(t *testing.T) {
			_, tbs := crlPlan(t, s, c.source, initial, nil)
			check(t, sign(t, c.source, tbs), false, false, 1, ErrConflict)
		})
		t.Run("ancestor_only", func(t *testing.T) {
			child := ca(t, "Child issuer", newKey(t), &c.source, 5)
			path, err := s.RegisterPath(uuid.New(), digest("child key"), req.Anchor,
				[][]byte{c.source.cert.Raw, child.cert.Raw}, clock())
			must(t, err)
			child.path = path
			childScope := crlRegister(t, s, child, crlNextURL)
			r, tbs := continuityLeafPlan(t, child, 18, crlNextURL)
			r.Publication = childScope
			childID, err := s.Reserve(r)
			must(t, err)
			must(t, s.Complete(childID, sign(t, child, tbs), clock()))

			// The CA material is used on all three paths. Only two serials
			// were issued by the generation whose name is being reused.
			proof.SourceUses = 3
			p, err := s.PrepareContinuity(req, proof, clock())
			must(t, err)
			must(t, s.RecheckContinuity(p, req.Source.Generation, req.SourceScope, proof.Candidate, clock()))
			must(t, s.run(false, func(tx transaction) error {
				v, err := read[continuityReceipt](tx, s.config.index("continuity", req.Target[:], proof.Candidate[:]))
				if err != nil {
					return err
				}
				if v.Uses != 3 || v.Issuances != 2 {
					return ErrConflict
				}
				return nil
			}))
			res, err := s.Resolve(r.Serial, child.path.Generation)
			must(t, err)
			if res.ID != childID || res.Request.Path != path || res.Request.Publication != childScope {
				t.Fatal("reassigned descendant leaf")
			}
			assertCRLProof(t, s, h, c.oldList)
		})
	})
}
