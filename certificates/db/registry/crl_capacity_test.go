// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestCRLGuardCapacityOne(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL, crlAlias)
		g, err := NewGuard([]*Store{s}, 300*time.Second, 1)
		must(t, err)
		a, tbs := crlPublishGrant(t, s, e, ref)
		der := crlGuardSign(t, g, s, e, a, tbs)
		got, err := g.ReadbackCRL(s, a, crlFirstURL)
		must(t, err)
		if !bytes.Equal(got, der) {
			t.Fatal("signed result lost at capacity one")
		}
		calls := 0
		_, err = g.SignCRL(t.Context(), s, a, func() ([]byte, error) {
			calls++
			return guardSign(e, tbs)
		})
		if err == nil || calls != 0 {
			t.Fatal("consumed number replayed", err, calls)
		}
	})
}

func TestGuardContinuationCapacity(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		g, err := NewGuard([]*Store{s}, 300*time.Second, 2)
		must(t, err)
		claims := func(name string) []access {
			r := make(resources)
			r.add(5, true, name)
			return r.ordered()
		}
		a, err := g.acquire(t.Context(), claims("a"), false)
		must(t, err)
		b, err := g.acquire(t.Context(), claims("b"), false)
		must(t, err)
		defer g.release(a)
		defer g.release(b)
		g.retainRank(a, 0)
		g.retainRank(b, 0)
		if _, err := g.acquire(t.Context(), claims("new"), false); err != ErrBusy {
			t.Fatal("new work bypassed saturated capacity", err)
		}
		if err := s.Close(); err != ErrBusy {
			t.Fatal("closed with live continuation", err)
		}
		resumed, err := g.acquireTicket(t.Context(), claims("stage-a"), false, a)
		must(t, err)
		if resumed != a {
			t.Fatal("continuation allocated another slot")
		}
		if _, err := g.acquireTicket(t.Context(), claims("promotion"), false, a); err != ErrInvalid {
			t.Fatal("live claim promotion accepted", err)
		}
		g.retainRank(a, 0)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := g.acquireTicket(ctx, claims("cancelled"), false, a); !errors.Is(err, context.Canceled) {
			t.Fatal("continuation lost cancellation", err)
		}
		if err := s.Close(); err != ErrBusy {
			t.Fatal("cancelled continuation lost lifetime", err)
		}
		resumed, err = g.acquireTicket(t.Context(), claims("stage-b"), false, b)
		must(t, err)
		if resumed != b {
			t.Fatal("second continuation allocated another slot")
		}
	})
}

func TestGuardConcurrentInstallation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		start := make(chan struct{})
		result := make(chan *Guard, 8)
		failures := make(chan error, 8)
		for i := 0; i < 8; i++ {
			go func() {
				<-start
				g, err := NewGuard([]*Store{s}, 300*time.Second, 1)
				result <- g
				failures <- err
			}()
		}
		close(start)
		var owner *Guard
		for i := 0; i < 8; i++ {
			if g := <-result; g != nil {
				if owner != nil {
					t.Fatal("two owners installed")
				}
				owner = g
			}
			err := <-failures
			if err != nil && err != ErrInvalid && err != ErrBusy && err != ErrConflict {
				t.Fatal("unexpected installation failure", err)
			}
		}
		if owner == nil || s.effects.Load() != owner {
			t.Fatal("lost unique owner")
		}
		a, tbs := crlPublishGrant(t, s, e, ref)
		der := crlGuardSign(t, owner, s, e, a, tbs)
		if _, err := NewGuard([]*Store{s}, 300*time.Second, 1); err == nil {
			t.Fatal("second owner accepted")
		}
		got, err := owner.ReadbackCRL(s, a, crlFirstURL)
		must(t, err)
		if !bytes.Equal(der, got) {
			t.Fatal("other constructor removed active result")
		}
	})
}

// Queue ownership is a unit-level lifetime invariant, independent of the
// scheduler winning the race between release and a waiting goroutine.
func TestGuardQueuedContinuationLifetime(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	g := guardOpen(t, s)
	g.mu.Lock()
	g.queue = append(g.queue, &ticket{continuation: true})
	g.mu.Unlock()
	if err := s.Close(); err != ErrBusy {
		t.Fatal("queued result lost store ownership", err)
	}
	g.mu.Lock()
	g.queue = nil
	g.mu.Unlock()
	must(t, s.Close())
}

func TestCRLGuardLiveReservationOwnership(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		g, err := NewGuard([]*Store{s}, 300*time.Second, 1)
		must(t, err)
		a, tbs := crlPublishGrant(t, s, e, ref)
		entered, release := make(chan struct{}), make(chan struct{})
		// Always unblock the real signer even when an assertion fails.
		done := make(chan error, 1)
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
			for range done {
			}
		}()
		go func() {
			_, err := g.SignCRL(t.Context(), s, a, func() ([]byte, error) {
				close(entered)
				<-release
				return guardSign(e, tbs)
			})
			done <- err
			close(done)
		}()
		select {
		case <-entered:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
		for i := 0; i < 8; i++ {
			if _, err := NewGuard([]*Store{s}, 300*time.Second, 1); err == nil {
				t.Fatal("competing owner installed during real signature")
			}
		}
		head, err := s.CRLStatus(ref)
		must(t, err)
		if head.Pending == nil || *head.Pending != a.Reservation || present(head.Staged) {
			t.Fatal("live reservation removed or fabricated")
		}
		if err := s.Close(); err != ErrBusy {
			t.Fatal("closed while signing", err)
		}
		close(release)
		must(t, <-done)
		if _, err := g.ReadbackCRL(s, a, crlFirstURL); err != nil {
			t.Fatal("signed result unavailable", err)
		}
	})
}

func TestContinuityCapacityOne(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		x := preflightHandover(t, s, f, false)
		x.g.mu.Lock()
		if len(x.g.running) != 0 || len(x.g.queue) != 0 {
			x.g.mu.Unlock()
			t.Fatal("preflight left a live operation")
		}
		x.g.capacity = 1
		x.g.mu.Unlock()
		_, der := x.confirm(t, s)
		if len(der) == 0 {
			t.Fatal("continuity result lost")
		}
		calls := 0
		_, err := x.g.SignCRL(t.Context(), s, x.preview, func() ([]byte, error) {
			calls++
			return guardSign(x.c.target, x.tbs)
		})
		if !errors.Is(err, ErrConflict) || calls != 0 {
			t.Fatal("continuity number replayed or wrong refusal cause", err, calls)
		}
	})
}
