// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func TestCompromiseCommitBoundary(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		req, tbs := plan(t, e, 41, "boundary")
		id, err := s.Reserve(req)
		must(t, err)
		key := incidentKey(t, req.SPKI)
		clean := incidentStatus(t, s, key, false)
		decision := incidentDecision(s, key)
		ref := CompromiseRef{Source: RevocationCompromise, ID: decision.ID}
		// Exercise the real backend rollback after every incident write
		// but before the storage transaction becomes visible.
		err = s.run(true, func(tx transaction) error {
			if err := s.blockKey(tx, key, decision, RevocationCompromise); err != nil {
				return err
			}
			if err := s.checkKey(tx, key, clean); err != ErrConflict {
				t.Fatal("version not invalidated inside the transaction")
			}
			return ErrUncertain
		})
		if err != ErrUncertain {
			t.Fatal("failed to reach rollback", err)
		}
		must(t, s.Close())
		s = f.open(t)
		if _, err := s.Compromise(ref); err != ErrMissing {
			t.Fatal("aborted decision survived rollback", err)
		}
		if incidentStatus(t, s, key, false) != clean {
			t.Fatal("aborted write bumped guard version")
		}
		// Signature completed before the incident, but was not yet stored.
		der := sign(t, e, tbs)
		must(t, blockTestSubject(s, key.RawDER(), decision))
		// Lose the acknowledgement and reopen without repeating the effect.
		must(t, s.Close())
		s = f.open(t)
		record, err := s.Compromise(ref)
		must(t, err)
		if record.Version != 1 || record.Declaration != decision {
			t.Fatal("lost committed decision")
		}
		items, next, err := s.KeyImpacts(ref, ImpactCursor{}, 32)
		must(t, err)
		if len(items) != 1 || items[0].ID != id || present(items[0].Fingerprint) || next != (ImpactCursor{}) {
			t.Fatal("pending reservation misrepresented as an issuance")
		}
		must(t, s.Complete(id, der, clock()))
		incidentInventory(t, s, ref, []uuid.UUID{id})
		incidentStatus(t, s, key, true)
		if err := s.run(true, func(tx transaction) error { return s.checkKey(tx, key, clean) }); err != ErrConflict {
			t.Fatal("old preflight survived committed write")
		}
	})
}

func TestCompromiseRevocationTransaction(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		scope, err := s.RegisterCRLScope(CRLScope{Owner: e.path, IDP: "https://test.example/issuing.crl"})
		must(t, err)
		original, _ := plan(t, e, 70, "original")
		key := incidentKey(t, original.SPKI)
		issue := func(n uint64, label string) uuid.UUID {
			r, tbs := planWithKey(t, e, n, label, original.SPKI)
			r.Publication = scope
			r.Protocol = Native
			r.Account = Digest{}
			r.Order = Digest{}
			id, err := s.Reserve(r)
			must(t, err)
			must(t, s.Complete(id, sign(t, e, tbs), clock()))
			return id
		}
		a := issue(70, "a")
		b := issue(71, "b")
		c := issue(72, "c")
		request := RevocationRequest{
			Authority: f.c.Site.Authority,
			Epoch:     f.c.Epoch,
			Revision:  f.c.Revision,
			Issuance:  a,
			Reason:    4,
			At:        clock(),
			Actor:     digest("authorized revoker"),
			Proof:     digest("reason and authority"),
		}
		must(t, s.RecordRevocation(request))
		incidentStatus(t, s, key, false)
		request.Issuance = b
		request.Reason = 1
		request.Component = digest("not a component")
		if err := s.RecordRevocation(request); err != ErrInvalid {
			t.Fatal("invalid selection accepted", err)
		}
		if _, err := s.Revocation(b); err != ErrMissing {
			t.Fatal("decision survived an invalid block")
		}
		head, err := s.CRLStatus(scope)
		must(t, err)
		if head.Sequence != 1 {
			t.Fatal("failed revocation left pending work")
		}
		incidentStatus(t, s, key, false)
		request.Component = Digest{}
		must(t, s.RecordRevocation(request))
		must(t, s.Close())
		s = f.open(t)
		incidentStatus(t, s, key, true)
		decision, err := s.Revocation(b)
		must(t, err)
		if decision.Request != request || decision.Sequence != 2 {
			t.Fatal("revocation did not survive reopen")
		}
		if _, err := s.Revocation(c); err != ErrMissing {
			t.Fatal("another title was implicitly revoked")
		}
		incidentInventory(t, s, CompromiseRef{Source: RevocationCompromise, ID: b}, []uuid.UUID{a, b, c})
		for _, op := range []Operation{Renew, Rekey} {
			next, _ := plan(t, e, 73, "replacement")
			if op == Renew {
				next.SPKI = original.SPKI
			}
			next.Protocol = Native
			next.Account = Digest{}
			next.Order = Digest{}
			next.Operation = op
			next.Previous = c
			if _, err := s.Reserve(next); err != ErrConflict {
				t.Fatal("compromised holder proof accepted", op, err)
			}
		}
	})
}

func TestCompromiseRolesAndVersion(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	alternate := private.PublicKey
	alternate.E = 3
	originalDER, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	must(t, err)
	alternateDER, err := x509.MarshalPKIXPublicKey(&alternate)
	must(t, err)
	original := incidentKey(t, originalDER)
	alias := incidentKey(t, alternateDER)
	if original.Equal(alias) {
		t.Fatal("different exponents confused")
	}
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		item := incidentIssue(t, s, e, 101, originalDER)
		if err := s.run(true, func(tx transaction) error { return s.protectCA(tx, alias) }); err != ErrConflict {
			t.Fatal("subject alias promoted to CA")
		}
		r, _ := plan(t, e, 102, "disjoint")
		fresh := incidentKey(t, r.SPKI)
		expected := incidentStatus(t, s, fresh, false)
		decision := incidentDecision(s, original)
		must(t, blockTestSubject(s, originalDER, decision))
		incidentStatus(t, s, alias, true)
		if err := s.CheckNonCAKey(alias); err != ErrConflict {
			t.Fatal("aliased key accepted")
		}
		must(t, s.run(true, func(tx transaction) error { return s.checkKey(tx, fresh, expected) }))
		if err := s.run(true, func(tx transaction) error { return s.checkKey(tx, fresh, KeyStatus{}) }); err != ErrConflict {
			t.Fatal("zero snapshot granted a right")
		}
		incidentInventory(t, s, CompromiseRef{Source: RevocationCompromise, ID: decision.ID}, []uuid.UUID{item})
	})
}

func TestCompromiseConcurrentDeclarations(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		req, _ := plan(t, e, 111, "concurrent")
		id := incidentIssue(t, s, e, 111, req.SPKI)
		key := incidentKey(t, req.SPKI)
		d := incidentDecision(s, key)
		const n = 6
		results := make(chan error, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range n {
			wg.Go(func() {
				<-start
				results <- blockTestSubject(s, req.SPKI, d)
			})
		}
		close(start)
		wg.Wait()
		close(results)
		accepted := 0
		for err := range results {
			if err == nil {
				accepted++
			} else if err != ErrConflict {
				t.Fatal(err)
			}
		}
		if accepted != 1 || incidentStatus(t, s, key, true).Version != 1 {
			t.Fatal("a single decision advanced more than once")
		}
		ref := CompromiseRef{Source: RevocationCompromise, ID: d.ID}
		incidentInventory(t, s, ref, []uuid.UUID{id})
		for _, limit := range []int{0, 33} {
			if _, _, err := s.KeyImpacts(ref, ImpactCursor{}, limit); err != ErrInvalid {
				t.Fatal("impact bounds not enforced", err)
			}
		}
		if _, _, err := s.KeyImpacts(ref, ImpactCursor{authority: uuid.New()}, 1); err != ErrInvalid {
			t.Fatal("foreign cursor accepted")
		}
	})
}

func TestCompromiseIndexIntegrity(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		req, _ := plan(t, e, 121, "integrity")
		incidentIssue(t, s, e, 121, req.SPKI)
		key := incidentKey(t, req.SPKI)
		decision := incidentDecision(s, key)
		must(t, blockTestSubject(s, req.SPKI, decision))
		ref := CompromiseRef{Source: RevocationCompromise, ID: decision.ID}
		record, err := s.Compromise(ref)
		must(t, err)
		selector := record.Selectors[0]
		// A full-byte mismatch at the expected hash is never a clean key.
		err = s.run(true, func(tx transaction) error {
			g, err := s.guard(tx, key)
			if err != nil {
				return err
			}
			g.Material[0] ^= 1
			if err := write(tx, s.config.index("key-guard", selector[:]), g); err != nil {
				return err
			}
			if _, err := s.keyStatus(tx, key); err != ErrStore {
				t.Fatal("accepted substituted material", err)
			}
			return ErrUncertain
		})
		if err != ErrUncertain {
			t.Fatal("guard corruption case did not reach rollback", err)
		}
		// An unavailable inventory must not undo or delay the block.
		must(t, s.run(true, func(tx transaction) error {
			return write(tx, s.config.index("guard-use", selector[:], number(1)), guardUse{
				ID:        uuid.New(),
				Selectors: record.Selectors,
			})
		}))
		if items, next, err := s.KeyImpacts(ref, ImpactCursor{}, 1); err != ErrStore || items != nil || next != (ImpactCursor{}) {
			t.Fatal("unverifiable inventory exposed", err)
		}
		incidentStatus(t, s, key, true)
		must(t, s.run(true, func(tx transaction) error {
			return write(tx, s.config.index("compromise-version"), uint64(0))
		}))
		if _, err := s.KeyStatus(key); err != ErrStore {
			t.Fatal("guard with regressed version accepted", err)
		}
	})
}
