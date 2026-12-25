// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func TestCRLRecoveryAndFencing(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		req, _ := crlIssue(t, s, e, ref, 71)
		crlPublish(t, s, e, ref)
		old := crlRead(t, s, ref)
		r, tbs := crlPrepare(t, s, e, ref)
		must(t, s.ReserveCRL(r))
		late := sign(t, e, tbs)
		must(t, s.Close())
		s = f.open(t)
		if err := s.ReserveCRL(r); err != ErrConflict {
			t.Fatal("reopened an uncertain authorization", err)
		}
		attempt := uuid.New()
		must(t, s.SuspendCRL(ref, r.Term, attempt))
		must(t, s.SuspendCRL(ref, r.Term, attempt))
		if err := s.SuspendCRL(ref, r.Term, uuid.New()); err != ErrConflict {
			t.Fatal("replaced recovery owner")
		}
		must(t, s.RecordRevocation(req))
		if _, err := s.PublishedCRL(ref, clock()); err == nil {
			t.Fatal("current list during hold")
		}
		held := crlRead(t, s, ref)
		if held.Reserved != "2" || held.Sequence != 1 || held.Phase != CRLSuspended || held.Term != r.Term+1 {
			t.Fatal("did not suspend and preserve the consumed number")
		}
		issuance, _ := plan(t, e, 72, "recovery hold")
		issuance.Publication = ref
		if _, err := s.Reserve(issuance); err != ErrConflict {
			t.Fatal("issued during hold", err)
		}
		proof := CRLRecovery{
			Authority: f.c.Site.Authority, Epoch: f.c.Epoch, Revision: f.c.Revision, Term: held.Term,
			Attempt: attempt, Final: held.CRLCheckpoint, Exclusion: digest("producer excluded"), Evidence: digest("final inventory"),
		}
		for _, mutate := range []func(*CRLRecovery){
			func(p *CRLRecovery) { p.Final = old.CRLCheckpoint },
			func(p *CRLRecovery) { p.Final.Reserved = "1" },
			func(p *CRLRecovery) { p.Final.Decisions = digest("other") },
			func(p *CRLRecovery) { p.Final.Published.Fingerprint = digest("foreign list") },
			func(p *CRLRecovery) { p.Exclusion = Digest{} },
			func(p *CRLRecovery) { p.Evidence = Digest{} },
			func(p *CRLRecovery) { p.Attempt = uuid.New() },
			func(p *CRLRecovery) {
				p.Final.Reserved = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 159), big.NewInt(1)).String()
			},
		} {
			bad := proof
			mutate(&bad)
			if err := s.ReconcileCRL(bad); err == nil {
				t.Fatal("accepted an obsolete, missing, exhausted or contradictory proof")
			}
		}
		proof.Final.Reserved = "18446744073709551616"
		must(t, s.ReconcileCRL(proof))
		must(t, s.Close())
		s = f.open(t)
		if err := s.ReconcileCRL(proof); err != ErrConflict {
			t.Fatal("advanced twice")
		}
		if err := s.StoreCRL(r, late, clock()); err != ErrConflict {
			t.Fatal("accepted old producer")
		}
		if _, err := s.Reserve(issuance); err != ErrConflict {
			t.Fatal("reopened before readback")
		}
		result := crlPublish(t, s, e, ref)
		h := crlRead(t, s, ref)
		if h.Published.Number != "18446744073709551617" || h.Published.Covered != 1 || h.Phase != CRLOpen ||
			h.Published.Fingerprint != sha256.Sum256(result) {
			t.Fatal("did not publish above all frozen evidence")
		}
		if _, err := s.Reserve(issuance); err != nil {
			t.Fatal("still suspended after confirmation", err)
		}
		if err := s.StoreCRL(r, late, clock()); err != ErrConflict {
			t.Fatal("regressed after publication")
		}
	})
}

func TestCRLProducerRace(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		plan, tbs := crlPrepare(t, s, e, ref)
		const count = 8
		type outcome struct {
			r   CRLReservation
			err error
		}
		start := make(chan struct{})
		results := make(chan outcome, count)
		var group sync.WaitGroup
		for range count {
			candidate := plan
			candidate.Producer = uuid.New()
			group.Go(func() {
				<-start
				results <- outcome{candidate, s.ReserveCRL(candidate)}
			})
		}
		close(start)
		group.Wait()
		close(results)
		var winner CRLReservation
		for result := range results {
			switch result.err {
			case nil:
				if winner.Producer != uuid.Nil {
					t.Fatal("two winners")
				}
				winner = result.r
			case ErrConflict:
			default:
				t.Fatal(result.err)
			}
		}
		if winner.Producer == uuid.Nil {
			t.Fatal("no winner")
		}
		der := sign(t, e, tbs)
		if err := s.StoreCRL(plan, der, clock()); err != ErrConflict {
			t.Fatal("another producer used the winner's number")
		}
		bad := bytes.Clone(der)
		bad[len(bad)-1] ^= 1
		if err := s.StoreCRL(winner, bad, clock()); err == nil {
			t.Fatal("accepted corrupt signature")
		}
		must(t, s.StoreCRL(winner, der, clock()))
		if err := s.ConfirmCRL(winner, map[string][]byte{crlFirstURL: der}, clock().Add(10*time.Minute)); err == nil {
			t.Fatal("acknowledged expired list")
		}
		must(t, s.ConfirmCRL(winner, map[string][]byte{crlFirstURL: der}, clock()))
	})
}

func TestCRLPathAndPopulation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := ca(t, "Root", newKey(t), nil, 1)
		e := ca(t, "First", f.key, &root, 2)
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		id := uuid.New()
		register := func(e issuer) Path {
			p, err := s.RegisterPath(id, f.c.Site.KeyPlan, pin, [][]byte{e.cert.Raw}, clock())
			must(t, err)
			return p
		}
		e.path = register(e)
		ref := crlRegister(t, s, e, crlFirstURL)
		oldReq, _ := crlIssue(t, s, e, ref, 202)
		first := crlPublish(t, s, e, ref)
		next := ca(t, "  FIRST  ", f.key, &root, 3)
		next.path = register(next)
		must(t, s.RefreshCRLPath(ref, e.path, next.path))
		got, err := s.PublishedCRL(ref, clock())
		must(t, err)
		if !bytes.Equal(got, first) {
			t.Fatal("lost previous version")
		}
		must(t, s.RecordRevocation(oldReq))
		crlPublish(t, s, next, ref)
		h := crlRead(t, s, ref)
		if h.Published.Number != "2" || h.Published.Covered != 1 || h.Published.Owner != next.path {
			t.Fatal("recertification lost decisions, number or version")
		}
		entries, err := s.CRLDecisions(ref, 1, 0, 1)
		must(t, err)
		entries[0].Serial = "999"
		r, tbs := crlPlan(t, s, next, h, entries)
		must(t, s.ReserveCRL(r))
		if err = s.StoreCRL(r, sign(t, next, tbs), clock()); err != ErrConflict {
			t.Fatal("signed a different population", err)
		}
		must(t, s.RecordParent(next.path, parentCRL(t, root, 1, clock(), next), clock(), 60))
		if _, err = s.PublishedCRL(ref, clock()); err != ErrConflict {
			t.Fatal("accepted issuer revoked by its parent", err)
		}
	})
}

func TestCRLAncestorCompromise(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := ca(t, "Root", newKey(t), nil, 1)
		e := ca(t, "Sub", f.key, &root, 2)
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		p, err := s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{e.cert.Raw}, clock())
		must(t, err)
		e.path = p
		ref := crlRegister(t, s, e, crlFirstURL)
		r, tbs := crlPrepare(t, s, e, ref)
		must(t, s.ReserveCRL(r))
		der := sign(t, e, tbs)
		must(t, s.StoreCRL(r, der, clock()))
		key, err := identity.ParseSPKI(root.cert.RawSubjectPublicKeyInfo)
		must(t, err)
		d := CompromiseDeclaration{
			ID: uuid.New(), Authority: f.c.Site.Authority, Epoch: f.c.Epoch, Revision: f.c.Revision,
			Key: key.Digest(), At: clock(), Actor: digest("local operator"), Proof: digest("anchor compromise"),
		}
		must(t, s.DeclareCACompromise(root.cert.RawSubjectPublicKeyInfo, d))
		if err = s.ConfirmCRL(r, map[string][]byte{crlFirstURL: der}, clock()); err != ErrConflict {
			t.Fatal("confirmed after ancestor compromise", err)
		}
	})
}
