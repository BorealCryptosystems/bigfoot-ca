// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestProviderAccess(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		left, right := initFixture(t, engine), initFixture(t, engine)
		s, peer := left.open(t), right.open(t)
		e := guardIssuer(t, s, left)
		ref := crlRegister(t, s, e, crlFirstURL)
		a, tbs := crlPublishGrant(t, s, e, ref)
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()

		var calls atomic.Int32
		key := newKey(t)
		// Exercise exclusion with real signatures on an independent test
		// key. Device compatibility is a separate provider qualification.
		possession := func() error {
			calls.Add(1)
			var challenge Digest
			if _, err := rand.Read(challenge[:]); err != nil {
				return err
			}
			signature, err := ecdsa.SignASN1(rand.Reader, key, challenge[:])
			if err != nil {
				return err
			}
			if !ecdsa.VerifyASN1(&key.PublicKey, challenge[:], signature) {
				return errors.New("provider signature rejected")
			}
			return nil
		}
		if err := s.WithProvider(ctx, a.Provider, possession); err != ErrClosed {
			t.Fatal("shared opening without a guard", err)
		}
		g := guardOpen(t, s, peer)
		if err := s.WithProvider(ctx, Digest{}, possession); err != ErrInvalid {
			t.Fatal("missing instance", err)
		}
		// Hold the exact same rank-5 claim as issuance and publication.
		claims := make(resources)
		claims.add(5, true, "handle", a.Provider[:])
		held, err := g.acquire(ctx, claims.ordered(), false)
		must(t, err)
		queued, stop := context.WithCancel(ctx)
		defer stop()
		result := make(chan error, 1)
		go func() { result <- peer.WithProvider(queued, a.Provider, possession) }()
		awaitGuardQueue(t, ctx, g, 1)
		must(t, s.WithProvider(ctx, digest("another provider"), possession))
		stop()
		if err := <-result; !errors.Is(err, context.Canceled) || calls.Load() != 1 {
			t.Fatal("overlapping or non-cancellable provider admission", err)
		}
		g.release(held)
		must(t, peer.WithProvider(ctx, a.Provider, possession))

		// Lose the result of a real CRL signature before staging. A
		// second participant cannot use the fenced handle after restart.
		signing, interrupt := context.WithCancel(ctx)
		defer interrupt()
		_, err = g.SignCRL(signing, s, a, func() ([]byte, error) {
			der, err := guardSign(e, tbs)
			interrupt()
			return der, err
		})
		if !errors.Is(err, ErrUncertain) {
			t.Fatal("missing uncertain signature", err)
		}
		if err := peer.WithProvider(ctx, a.Provider, possession); err != ErrBusy {
			t.Fatal("ignored provider fence", err)
		}
		must(t, s.Close())
		must(t, peer.Close())
		s, peer = left.open(t), right.open(t)
		if err := peer.WithProvider(ctx, a.Provider, possession); err != ErrClosed {
			t.Fatal("bypassed guard on cold open", err)
		}
		guardOpen(t, peer, s)
		if err := peer.WithProvider(ctx, a.Provider, possession); err != ErrBusy || calls.Load() != 2 {
			t.Fatal("ignored persistent provider fence", err, calls.Load())
		}
	})
}
