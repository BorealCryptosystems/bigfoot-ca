// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func TestCRLInterruptedPublication(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		req, _ := crlIssue(t, s, e, ref, 71)
		old := crlPublish(t, s, e, ref)
		r, tbs := crlPrepare(t, s, e, ref)
		must(t, s.ReserveCRL(r))
		late := sign(t, e, tbs)
		must(t, s.Close())
		s = f.open(t)
		must(t, s.cleanIncompleteCRLs())
		h := crlRead(t, s, ref)
		if h.Reserved != "2" || h.Pending != nil || h.Term != r.Term || h.Phase != CRLOpen {
			t.Fatal("incomplete publication not cleaned without releasing number")
		}
		if err := s.ReserveCRL(r); err != ErrConflict {
			t.Fatal("reopened an uncertain authorization", err)
		}
		if err := s.StoreCRL(r, late, clock()); err != ErrConflict {
			t.Fatal("accepted old producer", err)
		}
		got, err := s.PublishedCRL(ref, clock())
		must(t, err)
		if !bytes.Equal(got, old) {
			t.Fatal("last published list lost")
		}
		must(t, s.RecordRevocation(req))
		issuance, _ := plan(t, e, 72, "new operation")
		issuance.Publication = ref
		h = crlRead(t, s, ref)
		if h.Sequence != 1 || h.Published.Covered != 0 {
			t.Fatal("unpublished revocation was incorrectly credited")
		}
		result := crlPublish(t, s, e, ref)
		h = crlRead(t, s, ref)
		if h.Published.Number != "3" || h.Published.Covered != 1 || h.Published.Fingerprint != sha256.Sum256(result) {
			t.Fatal("independent publication reused a number or lost decisions")
		}
		_, err = s.Reserve(issuance)
		must(t, err)
		if err := s.StoreCRL(r, late, clock()); err != ErrConflict {
			t.Fatal("regressed after publication", err)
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
		must(t, recordTestCARevocation(s, root.cert.RawSubjectPublicKeyInfo, d))
		if err = s.ConfirmCRL(r, map[string][]byte{crlFirstURL: der}, clock()); err != ErrConflict {
			t.Fatal("confirmed after ancestor compromise", err)
		}
	})
}
