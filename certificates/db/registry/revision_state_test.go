// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

// Create an on-disk predecessor for testing proposal comparisons only.
// This fixture does not test the activation or distribution of signing rights.
func revisionHistory(t *testing.T, s *Store, p Proposal) Revision {
	t.Helper()
	ref, err := s.PrepareRevision(p, clock())
	must(t, err)
	head := Revision{Number: p.Expected + 1, Candidate: ref}
	must(t, s.run(true, func(tx transaction) error {
		if err := insert(tx, s.config.index("activation", number(head.Number)), ref); err != nil {
			return err
		}
		return write(tx, s.config.index("active-revision"), head)
	}))
	return head
}

func TestRevisionRetirement(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := revisionRoot(t, s, f)
		id := root.path.Generation
		r, tbs := plan(t, root, 61, "outstanding")
		effect, err := s.Reserve(r)
		must(t, err)
		p := revisionInput(f, root.path)
		advance := func() {
			head := revisionHistory(t, s, p)
			p.Previous = head.Candidate
			p.Expected = head.Number
		}
		advance()
		p.Spec.Bindings = nil
		p.Spec.Issuers[0].State = decision.Retired
		if _, err = s.PrepareRevision(p, clock()); err != ErrConflict {
			t.Fatal("skipped restriction", err)
		}
		p.Spec.Issuers[0].State = decision.Restricted
		advance()
		p.Spec.Issuers[0].State = decision.RevocationOnly
		p.Reversible = []uuid.UUID{id}
		advance()
		denied, _ := plan(t, root, 62, "no signing after restriction")
		for _, n := range []uint64{f.c.Revision, p.Expected} {
			denied.Revision = n
			if _, err = s.Reserve(denied); err != ErrConflict {
				t.Fatal("reserved under revocation-only issuer", err)
			}
		}
		if _, err = s.Resolve(denied.Serial, id); err != ErrMissing {
			t.Fatal("refusal consumed serial", err)
		}
		p.Reversible = nil
		p.Spec.Issuers[0].State = decision.Active
		_, err = s.PrepareRevision(p, clock())
		must(t, err)
		p.Spec.Issuers[0].State = decision.RevocationOnly
		advance()
		p.Reversible = []uuid.UUID{id}
		if _, err = s.PrepareRevision(p, clock()); err != ErrConflict {
			t.Fatal("restored reversible flag", err)
		}
		p.Reversible = nil
		p.Spec.Issuers[0].State = decision.Active
		if _, err = s.PrepareRevision(p, clock()); err != ErrConflict {
			t.Fatal("reactivated irreversible reduction", err)
		}
		p.Spec.Issuers[0].State = decision.Retired
		after := clock().Add(2 * time.Minute)
		if _, err = s.PrepareRevision(p, clock()); err != ErrConflict {
			t.Fatal("no attestation", err)
		}
		p.Closures = []Closure{{
			Generation: id, Certificates: digest("external certificates"),
			Commitments: digest("all effects"), Publication: digest("publication attestation"),
		}}
		if _, err = s.PrepareRevision(p, clock()); err != ErrConflict {
			t.Fatal("unresolved effect", err)
		}
		must(t, s.Complete(effect, sign(t, root, tbs), clock()))
		if _, err = s.PrepareRevision(p, after); err != ErrConflict {
			t.Fatal("caller fast-forwarded retirement", err)
		}
		s.now = func() time.Time { return clock().Add(time.Minute) }
		if _, err = s.PrepareRevision(p, clock().Add(time.Minute)); err != ErrConflict {
			t.Fatal("unexpired leaf", err)
		}
		s.now = func() time.Time { return after }
		ref, err := s.PrepareRevision(p, after)
		must(t, err)
		must(t, s.CheckSignerAccess(root.path))
		last := Revision{Number: p.Expected + 1, Candidate: ref}
		must(t, s.run(true, func(tx transaction) error {
			if err := insert(tx, s.config.index("activation", number(last.Number)), ref); err != nil {
				return err
			}
			return write(tx, s.config.index("active-revision"), last)
		}))
		must(t, s.Close())
		s = f.open(t)
		if err = s.CheckSignerAccess(root.path); err != ErrConflict {
			t.Fatal("retired handle available", err)
		}
		if _, err = s.RegisterCRLScope(CRLScope{Owner: root.path, IDP: crlFirstURL}); err != ErrConflict {
			t.Fatal("retired CRL key", err)
		}
		p.Previous = ref
		p.Expected = last.Number
		p.Closures = nil
		p.Spec.Issuers[0].State = decision.Active
		if _, err = s.PrepareRevision(p, clock()); err != ErrConflict {
			t.Fatal("retired generation restored", err)
		}
		if _, err = s.Receipt(effect); err != nil {
			t.Fatal("lost archived proof", err)
		}
		must(t, s.run(true, func(tx transaction) error {
			return write(tx, s.config.index("active-revision"), Revision{Number: last.Number - 1, Candidate: p.Previous})
		}))
		if _, err = s.CurrentRevision(); err != ErrStore {
			t.Fatal("partial rollback accepted", err)
		}
	})
}

func TestRevisionContinuity(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, partition := range []bool{false, true} {
			f := initFixture(t, engine)
			s := f.open(t)
			req, proof := continuityFixture(t, s, f, partition)
			path, scope, err := s.ContinuityTarget(req)
			must(t, err)
			p := revisionInput(f, req.Source)
			p.Spec.Issuers[0].CRLScope = req.SourceScope
			active := revisionHistory(t, s, p)
			p.Expected = active.Number
			p.Previous = active.Candidate
			req.Revision = active.Number
			v := p.Spec.Issuers[0]
			v.Path = path
			v.KeyRef = req.KeyRef
			v.CRLScope = scope
			v.ContinuityFrom = req.Source.Generation
			p.Spec.Issuers[0].State = decision.RevocationOnly
			p.Spec.Issuers = append(p.Spec.Issuers, v)
			p.Spec.Bindings[0].Fixed = path.Generation
			proof.Candidate, err = p.Digest()
			must(t, err)
			for i := range proof.Readings {
				proof.Readings[i].Candidate = proof.Candidate
			}
			if _, err = s.PrepareRevision(p, clock()); err != ErrMissing {
				t.Fatal("continuity without receipt", err)
			}
			got, err := s.PrepareContinuity(req, proof, clock())
			must(t, err)
			if got != path {
				t.Fatal("target changed")
			}
			ref, err := s.PrepareRevision(p, clock())
			must(t, err)
			if ref != proof.Candidate {
				t.Fatal("wrong dossier")
			}
			p.Policy = digest("changed policy")
			if _, err = s.PrepareRevision(p, clock()); err == nil {
				t.Fatal("dossier replayed for a different proposal")
			}
			head, err := s.CurrentRevision()
			if err != nil || head != active {
				t.Fatal("unexpected cutover", err)
			}
			must(t, s.Close())
		}
	})
}

func TestRevisionRevocationOnlyBootstrap(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	root := revisionRoot(t, s, f)
	p := revisionInput(f, root.path)
	p.Spec.Issuers[0].State = decision.RevocationOnly
	p.Spec.Bindings = nil
	must(t, s.CheckRevisionBase(p))
	p.Reversible = []uuid.UUID{root.path.Generation}
	if err := s.CheckRevisionBase(p); err != ErrConflict {
		t.Fatal("invented reactivation permission", err)
	}
	p.Reversible = nil
	active := revisionHistory(t, s, p)
	p.Previous = active.Candidate
	p.Expected = active.Number
	p.Spec.Issuers[0].State = decision.Active
	if err := s.CheckRevisionBase(p); err != ErrConflict {
		t.Fatal("promoted historical CRL signer", err)
	}
}

func TestRevisionChangedDuringPreparation(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	root := ca(t, "Offline", newKey(t), nil, 1)
	leaf := ca(t, "Sub", f.key, &root, 2)
	pin := sha256.Sum256(root.cert.Raw)
	must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
	path, err := s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{leaf.cert.Raw}, clock())
	must(t, err)
	must(t, s.RecordParent(path, parentCRL(t, root, 1, clock()), clock(), 0))
	p := revisionInput(f, path)
	digest, err := p.Digest()
	must(t, err)
	inspected, err := s.inspectPlan(p, clock())
	must(t, err)
	must(t, s.RecordParent(path, parentCRL(t, root, 2, clock(), leaf), clock(), 0))
	err = s.run(true, func(tx transaction) error { return s.checkRevision(tx, p, digest, inspected, clock()) })
	if err != ErrConflict {
		t.Fatal("accepted obsolete parent proof", err)
	}
	if _, err = s.LoadProposal(digest); err != ErrMissing {
		t.Fatal("invalid record created", err)
	}
	verifyInitial(t, s)
}
