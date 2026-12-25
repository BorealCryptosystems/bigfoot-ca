// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCRLGuardProducerRace(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		other := crlSecond(t, s)
		first := crlRegister(t, s, e, crlFirstURL)
		second := crlRegister(t, s, other, crlNextURL)
		r, _ := crlIssue(t, s, e, first, 74)
		g := guardOpen(t, s)
		a, tbs := crlPublishGrant(t, s, e, first)
		b, secondTBS := crlPublishGrant(t, s, other, second)
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		start := make(chan struct{})
		entered := make(chan struct{})
		wait := make(chan struct{})
		release := sync.OnceFunc(func() { close(wait) })
		var calls atomic.Int32
		type result struct {
			grant       PublicationAuthorization
			fingerprint Digest
			err         error
		}
		out := make(chan result, 2)
		var jobs sync.WaitGroup
		defer func() {
			release()
			cancel()
			jobs.Wait()
		}()
		for range 2 {
			grant := a
			grant.Reservation.Producer = uuid.New()
			jobs.Go(func() {
				<-start
				hash, err := g.SignCRL(ctx, s, grant, func() ([]byte, error) {
					if calls.Add(1) != 1 {
						return nil, ErrConflict
					}
					close(entered)
					select {
					case <-wait:
						return guardSign(e, tbs)
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				})
				out <- result{grant, hash, err}
			})
		}
		close(start)
		select {
		case <-entered:
		case early := <-out:
			t.Fatal("no winner", early.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		// A separate scope advances completely while both producers of the
		// first scope are live. A new revocation is not in the signed prefix.
		der := crlGuardSign(t, g, s, other, b, secondTBS)
		must(t, g.ConfirmCRL(ctx, s, b, map[string][]byte{crlNextURL: der}))
		must(t, s.CheckPublicationEvidence(second))
		d, err := g.Revoke(ctx, s, crlRevokeGrant(t, s, r))
		must(t, err)
		release()
		winner, loser := <-out, <-out
		if winner.err != nil {
			winner, loser = loser, winner
		}
		must(t, winner.err)
		if loser.err != ErrConflict && loser.err != ErrBusy || calls.Load() != 1 {
			t.Fatal("second producer admitted", loser.err, calls.Load())
		}
		if _, err = g.ReadbackCRL(s, loser.grant, crlFirstURL); err == nil {
			t.Fatal("foreign producer readback")
		}
		got, err := g.ReadbackCRL(s, winner.grant, crlFirstURL)
		must(t, err)
		if sha256.Sum256(got) != winner.fingerprint {
			t.Fatal("substituted list")
		}
		must(t, g.ConfirmCRL(ctx, s, winner.grant, map[string][]byte{crlFirstURL: got}))
		h := crlRead(t, s, first)
		if h.Sequence != d.Sequence || h.Published.Number != "1" || h.Published.Covered != 0 || s.CheckPublicationEvidence(first) == nil {
			t.Fatal("uncovered revocation credited")
		}
		next, nextTBS := crlPublishGrant(t, s, e, first)
		secondDER := crlGuardSign(t, g, s, e, next, nextTBS)
		if err = g.ConfirmCRL(ctx, s, next, map[string][]byte{crlFirstURL: got}); err == nil {
			t.Fatal("older list accepted")
		}
		must(t, g.ConfirmCRL(ctx, s, next, map[string][]byte{crlFirstURL: secondDER}))
		must(t, s.CheckPublicationEvidence(first))
		if err = g.ConfirmCRL(ctx, s, winner.grant, map[string][]byte{crlFirstURL: got}); err == nil {
			t.Fatal("overwrote newer list")
		}
		if h = crlRead(t, s, first); h.Published.Number != "2" || h.Published.Covered != d.Sequence || h.Published.Fingerprint != sha256.Sum256(secondDER) {
			t.Fatal("monotonicity failed")
		}
	})
}

func TestCRLGuardRecovery(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, crlFirstURL)
		req, _ := crlIssue(t, s, e, ref, 81)
		g := guardOpen(t, s)
		a, tbs := crlPublishGrant(t, s, e, ref)
		ctx := t.Context()
		var lost []byte
		_, err := g.SignCRL(ctx, s, a, func() ([]byte, error) {
			var err error
			lost, err = guardSign(e, tbs)
			if err != nil {
				return nil, err
			}
			return nil, context.Canceled
		})
		if err != ErrUncertain || len(lost) == 0 {
			t.Fatal("uncertain effect missing", err)
		}
		must(t, s.Close())
		s = site.open(t)
		g = guardOpen(t, s)
		if _, err = g.SignCRL(ctx, s, a, func() ([]byte, error) { t.Fatal("replayed uncertain signature"); return nil, nil }); err == nil {
			t.Fatal("reopened commitment")
		}
		if err = s.StoreCRL(a.Reservation, lost, clock()); err != ErrConflict {
			t.Fatal("late producer", err)
		}
		attempt := uuid.New()
		actor := digest("recovery officer")
		if err = g.SuspendPublication(ctx, s, ref, 1, attempt, Digest{}); err == nil {
			t.Fatal("no recovery actor")
		}
		must(t, g.SuspendPublication(ctx, s, ref, 1, attempt, actor))
		must(t, g.SuspendPublication(ctx, s, ref, 1, attempt, actor))
		if err = g.SuspendPublication(ctx, s, ref, 1, attempt, digest("other actor")); err == nil {
			t.Fatal("replaced recovery actor")
		}
		req.Reason = 1
		d, err := g.Revoke(ctx, s, crlRevokeGrant(t, s, req))
		must(t, err)
		incident, err := s.Compromise(CompromiseRef{Source: RevocationCompromise, ID: req.Issuance})
		must(t, err)
		if incident.Declaration.Revision != req.Revision || d.Request != req {
			t.Fatal("compromise not bound")
		}
		h := crlRead(t, s, ref)
		recovery := CRLRecovery{
			Authority: s.AuthorityID(), Epoch: s.Epoch(), Revision: req.Revision, Term: h.Term, Attempt: attempt,
			Final: h.CRLCheckpoint, Evidence: digest("full frozen proof"),
		}
		if err = g.ReconcilePublication(ctx, s, recovery, actor); err == nil {
			t.Fatal("accepted incomplete exclusion")
		}
		recovery.Exclusion = digest("former producer stopped")
		must(t, g.ReconcilePublication(ctx, s, recovery, actor))
		next, body := crlPublishGrant(t, s, e, ref)
		if next.Reservation.Number != "2" || next.Reservation.Term <= a.Reservation.Term {
			t.Fatal("number not burned")
		}
		der := crlGuardSign(t, g, s, e, next, body)
		if _, err = g.DistributionCRL(s, crlFirstURL); err == nil {
			t.Fatal("served before recovery confirmation")
		}
		if err = g.ConfirmCRL(ctx, s, a, map[string][]byte{crlFirstURL: lost}); err == nil {
			t.Fatal("old producer confirmed")
		}
		must(t, s.Close())
		s = site.open(t)
		g = guardOpen(t, s)
		check, err := g.ReadbackCRL(s, next, crlFirstURL)
		must(t, err)
		if !bytes.Equal(check, der) {
			t.Fatal("lost staged candidate")
		}
		must(t, g.ConfirmCRL(ctx, s, next, map[string][]byte{crlFirstURL: check}))
		must(t, s.CheckPublicationEvidence(ref))
		if got, err := g.DistributionCRL(s, crlFirstURL); err != nil || !bytes.Equal(got, der) {
			t.Fatal("bad recovery", err)
		}
	})
}

func TestCRLGuardIncident(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, crlFirstURL)
		r, _ := crlIssue(t, s, e, ref, 89)
		g := guardOpen(t, s)
		key := incidentKey(t, e.cert.RawSubjectPublicKeyInfo)
		incident := incidentDecision(s, key)
		a, tbs := crlPublishGrant(t, s, e, ref)
		var block error
		_, err := g.SignCRL(t.Context(), s, a, func() ([]byte, error) {
			der, err := guardSign(e, tbs)
			if err != nil {
				return nil, err
			}
			block = s.DeclareCACompromise(key.RawDER(), incident)
			return der, nil
		})
		must(t, block)
		if err != ErrUncertain || present(crlRead(t, s, ref).Staged) {
			t.Fatal("compromised producer staged", err)
		}
		incidentStatus(t, s, key, true)
		if _, err = g.DistributionCRL(s, crlFirstURL); err == nil {
			t.Fatal("served compromised list")
		}
		_, err = g.Revoke(t.Context(), s, crlRevokeGrant(t, s, r))
		must(t, err)
	})
}
