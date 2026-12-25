// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func TestContinuityRefusals(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		c := newContinuityCase(t, s, f, false)
		req, proof := c.req, c.proof
		target, _, err := s.ContinuityTarget(req)
		must(t, err)
		old := crlRead(t, s, req.SourceScope)
		check := func(name string, r ContinuityRequest, p ContinuityProof, want error) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				path, err := s.PrepareContinuity(r, p, clock())
				if err != want || path != (Path{}) {
					t.Fatalf("expected %v and no archived target, got %v", want, err)
				}
				if _, err = s.LoadPath(target); err != ErrMissing {
					t.Fatal("refusal left a usable target", err)
				}
				if err = s.run(false, func(tx transaction) error {
					return requireAbsent(tx, s.config.index("generation", req.Target[:]))
				}); err != nil {
					t.Fatal("partial generation after refusal", err)
				}
				assertCRLProof(t, s, old, c.oldList)
				head, err := s.CurrentRevision()
				must(t, err)
				if head.Number != req.Revision || present(head.Candidate) {
					t.Fatal("changed active revision")
				}
			})
		}
		for _, tc := range []struct {
			name   string
			damage func(*ContinuityProof)
			want   error
		}{
			{"no operator", func(p *ContinuityProof) { p.Operator = Digest{} }, ErrInvalid},
			{"no candidate", func(p *ContinuityProof) { p.Candidate = Digest{} }, ErrInvalid},
			{"no exclusion", func(p *ContinuityProof) { p.Exclusion = Digest{} }, ErrInvalid},
			{"no new writer", func(p *ContinuityProof) { p.Writers = nil }, ErrInvalid},
			{"two writers", func(p *ContinuityProof) { p.Writers = []uuid.UUID{uuid.New(), uuid.New()} }, ErrInvalid},
			{"no old writer", func(p *ContinuityProof) { p.PreviousWriter = uuid.Nil }, ErrInvalid},
			{"foreign old writer", func(p *ContinuityProof) { p.PreviousWriter = uuid.New() }, ErrConflict},
			{"foreign snapshot", func(p *ContinuityProof) { p.SourceChange++ }, ErrConflict},
			{"incomplete history", func(p *ContinuityProof) { p.SourceUses = 0 }, ErrConflict},
			{"no parent proof", func(p *ContinuityProof) { p.ParentCRL = nil }, ErrConflict},
			{"no trial leaf", func(p *ContinuityProof) { p.TrialLeaf = nil }, ErrInvalid},
			{"no trial list", func(p *ContinuityProof) { p.TrialCRL = nil }, ErrInvalid},
			{"wrongly signed list", func(p *ContinuityProof) { p.TrialCRL[len(p.TrialCRL)-1] ^= 1 }, ErrConflict},
			{"wrongly signed leaf", func(p *ContinuityProof) { p.TrialLeaf[len(p.TrialLeaf)-1] ^= 1 }, ErrConflict},
			{"foreign parent proof", func(p *ContinuityProof) { p.ParentCRL = c.oldList }, ErrConflict},
			{"no client observations", func(p *ContinuityProof) { p.Readings = nil }, ErrConflict},
			{"missing historical alias", func(p *ContinuityProof) { p.Readings = p.Readings[1:] }, ErrConflict},
			{"wrong client", func(p *ContinuityProof) { p.Readings[0].Client = digest("unrelated") }, ErrConflict},
			{"missing client report", func(p *ContinuityProof) { p.Readings[0].Report = Digest{} }, ErrInvalid},
			{"wrong client revision", func(p *ContinuityProof) { p.Readings[0].Candidate = digest("old") }, ErrInvalid},
			{"wrong client acceptance", func(p *ContinuityProof) { p.Readings[0].Accepted = p.Readings[0].Rejected }, ErrConflict},
			{"no demonstrated rejection", func(p *ContinuityProof) { p.Readings[0].Rejected = Digest{} }, ErrConflict},
		} {
			bad := proof
			bad.Readings = slices.Clone(proof.Readings)
			bad.TrialLeaf = bytes.Clone(proof.TrialLeaf)
			bad.TrialCRL = bytes.Clone(proof.TrialCRL)
			tc.damage(&bad)
			check(tc.name, req, bad, tc.want)
		}
		for _, tc := range []struct {
			name   string
			damage func(*ContinuityRequest)
			want   error
		}{
			{"missing continuity mode", func(r *ContinuityRequest) { r.Mode = "" }, ErrInvalid},
			{"same generation", func(r *ContinuityRequest) { r.Target = r.Source.Generation }, ErrInvalid},
			{"another authority", func(r *ContinuityRequest) { r.Authority = uuid.New() }, ErrInvalid},
			{"another epoch", func(r *ContinuityRequest) { r.Epoch++ }, ErrInvalid},
			{"stale revision", func(r *ContinuityRequest) { r.Revision++ }, ErrConflict},
			{"untrusted anchor", func(r *ContinuityRequest) { r.Anchor = digest("foreign") }, ErrMissing},
			{"unproven client set", func(r *ContinuityRequest) { r.Clients = nil }, ErrInvalid},
			{"unbounded inventory", func(r *ContinuityRequest) { r.MaxUses = 0 }, ErrInvalid},
			{"dropped historical URL", func(r *ContinuityRequest) { r.Aliases = nil }, ErrConflict},
			{"partition overlaps old IDP", func(r *ContinuityRequest) { r.Mode = PartitionedLists }, ErrConflict},
			{"different name", func(r *ContinuityRequest) {
				r.Intermediates = [][]byte{ca(t, "Different name", c.target.key, &c.parent, 3).cert.Raw}
			}, ErrConflict},
			{"same key and AKI without discriminator", func(r *ContinuityRequest) {
				r.Intermediates = [][]byte{ca(t, "Issuing CA", c.source.key, &c.parent, 4).cert.Raw}
			}, ErrConflict},
			{"same parent and CA serial", func(r *ContinuityRequest) {
				r.Intermediates = [][]byte{ca(t, "Issuing CA", c.target.key, &c.parent, 2).cert.Raw}
			}, ErrConflict},
		} {
			bad := req
			tc.damage(&bad)
			check(tc.name, bad, proof, tc.want)
		}
		alternate := req
		alternate.Mode = PartitionedLists
		alternate.IDP = crlNextURL
		alternate.Aliases = nil
		check("two URLs without signed partition", alternate, proof, ErrInvalid)
		revoked := proof
		revoked.ParentCRL = parentCRL(t, c.parent, 2, clock(), c.target)
		check("target revoked by parent", req, revoked, ErrConflict)
		// A valid target signature and matching reports do not permit a
		// serial already allocated to the old issuer.
		duplicate := proof
		duplicate.Readings = slices.Clone(proof.Readings)
		_, body := continuityLeafPlan(t, c.target, 15, req.IDP)
		duplicate.TrialLeaf = sign(t, c.target, body)
		for i := range duplicate.Readings {
			if duplicate.Readings[i].Leaf == sha256.Sum256(proof.TrialLeaf) {
				duplicate.Readings[i].Leaf = sha256.Sum256(duplicate.TrialLeaf)
			}
		}
		check("duplicate historical serial", req, duplicate, ErrConflict)
		// Issue an independently valid successor list without advancing the
		// counter, then a higher one omitting a durable revocation.
		entries, err := s.CRLDecisions(req.SourceScope, old.Sequence, 0, 1)
		must(t, err)
		below := old
		below.Reserved = ""
		_, regressive := crlPlan(t, s, c.target, below, entries)
		bad := proof
		bad.TrialCRL = sign(t, c.target, regressive)
		check("regressive list", req, bad, ErrConflict)
		_, incomplete := crlPlan(t, s, c.target, old, nil)
		bad.TrialCRL = sign(t, c.target, incomplete)
		check("missing historical decision", req, bad, ErrConflict)
		// All negative attempts rolled back, including key and identifier
		// reservations. The original dossier can still be prepared.
		_, err = s.PrepareContinuity(req, proof, clock())
		must(t, err)
		assertCRLProof(t, s, old, c.oldList)
	})
}

func TestContinuityConcurrentEvidence(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		c := newContinuityCase(t, s, f, false)
		req, proof := c.req, c.proof
		target, scope, err := s.ContinuityTarget(req)
		must(t, err)
		r, _ := continuityLeafPlan(t, c.source, 97, req.IDP)
		r.Publication = req.SourceScope
		start := make(chan struct{})
		var prep, reserve error
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			_, prep = s.PrepareContinuity(req, proof, clock())
		})
		wg.Go(func() {
			<-start
			_, reserve = s.Reserve(r)
		})
		close(start)
		wg.Wait()
		must(t, reserve)
		if prep != nil && prep != ErrConflict && prep != ErrUncertain {
			t.Fatal("unexpected concurrent outcome", prep)
		}
		if err = s.RecheckContinuity(target, req.Source.Generation, scope, proof.Candidate, clock()); err == nil {
			t.Fatal("competitive reservation did not invalidate dossier")
		}
		if _, err = s.PrepareContinuity(req, proof, clock()); err != ErrUncertain {
			t.Fatal("ignored uncertain reservation", err)
		}
		if _, err = s.Resolve("97", req.Source.Generation); err != nil {
			t.Fatal("preparation displaced original reservation", err)
		}
	})
}

func TestContinuityPartitionSerialCollision(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		c := newContinuityCase(t, s, f, true)
		req, proof := c.req, c.proof
		old := crlRead(t, s, req.SourceScope)
		target, _, err := s.ContinuityTarget(req)
		must(t, err)

		// This partition has its own valid, empty list. Only the historical
		// serial registry can rule out the otherwise valid trial certificate.
		_, body := continuityLeafPlan(t, c.target, 15, req.IDP)
		original := sha256.Sum256(proof.TrialLeaf)
		proof.TrialLeaf = sign(t, c.target, body)
		chain := Chain{DER: [][]byte{c.parent.cert.Raw, c.target.cert.Raw}}
		leaf, err := continuityLeaf(chain, proof.TrialLeaf, clock())
		must(t, err)
		pub, err := leaf.CheckPublication(proof.TrialCRL, clock(), nil)
		must(t, err)
		if pub.Present || pub.DistributionPoint != req.IDP {
			t.Fatal("trial leaf is not eligible in the new partition")
		}
		if _, err = leaf.CheckPublication(c.oldList, clock(), nil); err == nil {
			t.Fatal("foreign partition accepted")
		}
		for i := range proof.Readings {
			rec := &proof.Readings[i]
			if rec.Leaf == original {
				rec.Leaf = sha256.Sum256(proof.TrialLeaf)
				rec.Report = sha256.Sum256(encode(rec.Client[:], []byte(rec.URL), rec.Leaf[:], rec.Accepted[:], rec.Rejected[:]))
			}
		}
		if _, err = s.PrepareContinuity(req, proof, clock()); err != ErrConflict {
			t.Fatal("partition allowed duplicate serial", err)
		}
		if _, err = s.LoadPath(target); err != ErrMissing {
			t.Fatal("retained target after collision", err)
		}
		originalIssue, err := s.Resolve("15", uuid.Nil)
		must(t, err)
		if originalIssue.ID != c.issued || originalIssue.Request.Path != req.Source {
			t.Fatal("collision changed original serial binding")
		}
		assertCRLProof(t, s, old, c.oldList)
	})
}
