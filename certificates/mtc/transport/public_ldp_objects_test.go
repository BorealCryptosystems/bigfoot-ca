// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/stretchr/testify/require"
)

func TestLDPCommonCancellation(t *testing.T) {
	for _, cancelLeader := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var o ldpObjects
			req := ldp.ObjectRequest{Snapshot: [32]byte{1}, Kind: "universal"}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			var first, second []byte
			var err1, err2 error
			go func() {
				first, err1 = o.common(ctx, req, func() ([]byte, error) {
					<-done
					return []byte{1}, nil
				})
			}()
			synctest.Wait()
			go func() {
				second, err2 = o.common(t.Context(), req, func() ([]byte, error) {
					return []byte{2}, nil
				})
			}()
			synctest.Wait()
			require.Nil(t, second)
			if cancelLeader {
				cancel()
			}
			close(done)
			synctest.Wait()
			require.NoError(t, err2)
			require.Empty(t, o.pending)
			if cancelLeader {
				require.ErrorIs(t, err1, context.Canceled)
				require.Nil(t, first)
				require.Equal(t, []byte{2}, second)
			} else {
				require.NoError(t, err1)
				require.Equal(t, []byte{1}, first)
				require.Equal(t, first, second)
			}
		})
	}
	// Both waiters enter common while the first owner is still active.
	// After cancellation they join one new builder. Cancel that builder
	// too. Neither waiter may initiate a third acquisition.
	synctest.Test(t, func(t *testing.T) {
		var o ldpObjects
		req := ldp.ObjectRequest{Snapshot: [32]byte{2}, Kind: "compact"}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		errs := make(chan error, 3)
		go func() {
			_, err := o.common(ctx, req, func() ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() })
			errs <- err
		}()
		synctest.Wait()
		enter := make(chan context.CancelFunc, 2)
		release := make(chan struct{})
		for range 2 {
			go func() {
				retryCtx, abort := context.WithCancel(t.Context())
				defer abort()
				_, err := o.common(retryCtx, req, func() ([]byte, error) {
					enter <- abort
					<-release
					return []byte{1}, nil
				})
				errs <- err
			}()
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		require.Len(t, enter, 1)
		abort := <-enter
		abort()
		close(release)
		synctest.Wait()
		require.Empty(t, enter, "a third acquisition violated the retry bound")
		require.Len(t, errs, 3)
		for range 3 {
			require.ErrorIs(t, <-errs, context.Canceled)
		}
		require.Empty(t, o.pending)
	})
}

// Verify the exact edge independently of the real network and wall clock.
// Both CA-first and mirror-first signatures can set the oldest instant.
func TestLDPSelectionDeadline(t *testing.T) {
	const age = 4 * time.Second
	start := time.Unix(1700000000, 0).UTC()
	later := start.Add(time.Second)
	for _, times := range []localTimes{{ca: start, mirror: later}, {ca: later, mirror: start}} {
		early := start.Add(2*time.Second - time.Nanosecond)
		require.True(t, times.fresh(early, age))
		require.False(t, times.due(early, age, time.Second))
		boundary := early.Add(time.Nanosecond)
		require.True(t, times.fresh(boundary, age))
		require.True(t, times.due(boundary, age, time.Second))
	}
}
