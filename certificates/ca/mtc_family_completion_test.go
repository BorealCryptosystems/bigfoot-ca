// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/stretchr/testify/require"
)

func finalizeMTCFamilyOrder(t *testing.T, x *mtcFamilyACMEFixture, order *acme.Order) error {
	t.Helper()
	provider, err := x.auth.LoadProvisionerByID(order.ProvisionerID)
	require.NoError(t, err)
	p, ok := provider.(acme.Provisioner)
	require.True(t, ok)
	return order.FinalizeMTC(t.Context(), x.store, x.csr, x.auth, x.gate, p)
}

func TestMTCFamilyCompletionPages(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyACMEFixtureCapacity(t, driver, false, 3)
			checkpoints := &mtcFamilyCheckpoint{family: x.runtime.selector}
			t.Cleanup(func() { require.NoError(t, checkpoints.Close()) })
			var orders []*acme.Order
			var stranded *acme.Order
			for number := 1; number <= 3; number++ {
				count := 3
				if number == 3 {
					count = 1
				}
				for range count {
					order := x.readyOrder(t)
					require.NoError(t, finalizeMTCFamilyOrder(t, x, order))
					orders = append(orders, order)
				}
				if number == 1 {
					stranded = x.readyOrder(t)
					require.Error(t, finalizeMTCFamilyOrder(t, x, stranded), "full journal refuses append")
					bound, err := x.store.GetOrder(t.Context(), stranded.ID)
					require.NoError(t, err)
					require.NotNil(t, bound.MTC)
				}
				for range count {
					_, err := checkpoints.Step(t.Context())
					require.NoError(t, err)
				}
			}
			s, err := newMTCFamilyCompletion(x.runtime.selector, x.store, x.auth, 1)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			count, err := s.Step(t.Context())
			require.NoError(t, err)
			require.Equal(t, 2, count, "one current page and one historical page")
			current, err := x.store.GetOrder(t.Context(), orders[len(orders)-1].ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusValid, current.Status, "current work must precede the historical backlog")
			for pass := 0; pass < 16 && s.next < 3; pass++ {
				count, err = s.Step(t.Context())
				require.NoError(t, err)
				require.LessOrEqual(t, count, 2)
			}
			require.Equal(t, uint16(3), s.next, "historical pages must make progress beyond the first reference")
			require.Nil(t, s.history)
			require.Equal(t, uint16(3), s.current.number)
			for i, order := range orders {
				valid, err := x.store.GetOrder(t.Context(), order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusValid, valid.Status)
				cert, err := x.store.GetCertificate(t.Context(), valid.CertificateID)
				require.NoError(t, err)
				number := uint16(i/3 + 1)
				trust := x.runtime.options.Runtime.Trust
				trust.LogNumber = number
				trust.Now, trust.Purpose = time.Now(), x509.ExtKeyUsageAny
				leaf, err := certificate.VerifyStandalone(cert.Leaf.Raw, trust)
				require.NoError(t, err)
				require.Equal(t, uint64(number)<<48|uint64(i%3), leaf.SerialNumber.Uint64())
			}
			invalid, err := x.store.GetOrder(t.Context(), stranded.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusInvalid, invalid.Status, "closed unappended reservation must not pin the historical queue")
			require.Empty(t, invalid.CertificateID)
			require.NotNil(t, invalid.Error)
			guardCalls, mirrorCalls := x.runtime.guardCalls.Load(), x.runtime.mirrorCalls.Load()
			for range 3 {
				count, err = s.Step(t.Context())
				require.NoError(t, err)
				require.Zero(t, count)
				require.Nil(t, s.history)
			}
			require.Equal(t, guardCalls, x.runtime.guardCalls.Load())
			require.Equal(t, mirrorCalls, x.runtime.mirrorCalls.Load())
			require.NoError(t, s.Close())
			// Reconstruct the supervisor with no retained cursors. Empty closed
			// queues are skipped and a new current operation completes via Run.
			order := x.readyOrder(t)
			require.NoError(t, finalizeMTCFamilyOrder(t, x, order))
			_, err = checkpoints.Step(t.Context())
			require.NoError(t, err)
			s, err = newMTCFamilyCompletion(x.runtime.selector, x.store, x.auth, 1)
			require.NoError(t, err)
			assertMTCFamilyCompletionRun(t, s, x, order.ID)
			require.Equal(t, uint16(3), s.next)
			require.NoError(t, s.Close())
			_, _, err = x.runtime.selector.family.Current(t.Context())
			require.NoError(t, err, "completion does not close authority-owned handles")
		})
	}
}

func assertMTCFamilyCompletionRun(t *testing.T, s *mtcFamilyCompletion, x *mtcFamilyACMEFixture, orderID string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- s.Run(ctx, 10*time.Millisecond, 0) }()
	deadline := time.NewTimer(300 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-finished:
			t.Fatalf("completion stopped before result: %v", err)
		case <-deadline.C:
			t.Fatal("completion supervision deadline expired")
		case <-tick.C:
			order, err := x.store.GetOrder(t.Context(), orderID)
			require.NoError(t, err)
			if order.Status == acme.StatusValid {
				_, err = s.Step(ctx)
				require.Error(t, err)
				require.Error(t, s.Run(ctx, time.Second, 0))
				require.Error(t, s.Close())
				cancel()
				select {
				case err := <-finished:
					require.ErrorIs(t, err, context.Canceled)
				case <-deadline.C:
					t.Fatal("completion did not stop after cancellation")
				}
				return
			}
		}
	}
}

func TestMTCFamilyCompletionRefusals(t *testing.T) {
	x := newMTCFamilyACMEFixture(t, "bbolt")
	y := newMTCFamilyACMEFixture(t, "bbolt")
	_, err := newMTCFamilyCompletion(x.runtime.selector, y.store, x.auth, 1)
	require.Error(t, err)
	_, err = newMTCFamilyCompletion(x.runtime.selector, x.store, y.auth, 1)
	require.Error(t, err)
	_, err = newMTCFamilyCompletion(x.runtime.selector, x.store, x.auth, 0)
	require.Error(t, err)
	_, err = newMTCFamilyCompletion(nil, x.store, x.auth, 1)
	require.Error(t, err)
	s, err := newMTCFamilyCompletion(x.runtime.selector, x.store, x.auth, 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = s.Step(ctx)
	require.ErrorIs(t, err, context.Canceled)
	_, err = s.Step(nil)
	require.Error(t, err)
	require.Error(t, s.Run(t.Context(), 0, 0))
	require.Error(t, s.Run(t.Context(), time.Second, -1))
	require.NoError(t, s.Close())
	_, err = s.Step(t.Context())
	require.Error(t, err)
	require.Error(t, s.Run(t.Context(), time.Second, 0))
	require.Zero(t, x.runtime.guardCalls.Load())
	require.Zero(t, x.runtime.mirrorCalls.Load())
	order := x.readyOrder(t)
	require.NoError(t, finalizeMTCFamilyOrder(t, x, order))
	checkpoints := &mtcFamilyCheckpoint{family: x.runtime.selector}
	_, err = checkpoints.Step(t.Context())
	require.NoError(t, err)
	require.NoError(t, checkpoints.Close())
	x.runtime.stopMirror()
	x.runtime.stopGuard()
	s, err = newMTCFamilyCompletion(x.runtime.selector, x.store, x.auth, 1)
	require.NoError(t, err)
	err = s.Run(t.Context(), time.Millisecond, 0)
	require.ErrorContains(t, err, "historical journal 1 completion")
	stored, err := x.store.GetOrder(t.Context(), order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusProcessing, stored.Status)
	require.Empty(t, stored.CertificateID, "an unavailable signer must not manufacture completion")
}
