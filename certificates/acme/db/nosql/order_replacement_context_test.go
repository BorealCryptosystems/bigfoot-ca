// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"
)

func TestOrderReplacementContextLocal(t *testing.T) {
	exerciseOrderReplacementContext(t, false)
}

func TestOrderReplacementContextShared(t *testing.T) {
	exerciseOrderReplacementContext(t, true)
}

func exerciseOrderReplacementContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		f := newOrderCreationFixture(t, adapter, owner)
		for _, kind := range []string{"replacement", "pop-replacement"} {
			t.Run(kind, func(t *testing.T) {
				previous := f.prepare(t, kind)
				// Exercise actual expiration, including the nosql server clock.
				previous.order.ExpiresAt = time.Now().Add(3 * time.Second)
				for _, authz := range previous.authorizations {
					authz.ExpiresAt = previous.order.ExpiresAt
				}
				require.NoError(t, previous.invoke(t.Context()))
				before := snapshotPoPContext(t, owner)
				for {
					now, err := adapter.orderNow(t.Context())
					require.NoError(t, err)
					if !now.Before(previous.order.ExpiresAt) {
						break
					}
					timer := time.NewTimer(min(previous.order.ExpiresAt.Sub(now), 200*time.Millisecond))
					select {
					case <-timer.C:
					case <-t.Context().Done():
						timer.Stop()
						t.Fatal("replacement fixture cancelled")
					}
				}
				for _, outcome := range []string{"success", "read-error", "before-error", "after-error", "after-cancel"} {
					t.Run(outcome, func(t *testing.T) {
						next := f.prepare(t, kind)
						before.restore(t, owner)
						ctx, cancel := context.WithCancel(context.WithValue(t.Context(), popFinalizationContextKey{}, next))
						defer cancel()
						probe := &popFinalizationProbe{
							popContextProbe: &popContextProbe{DB: owner},
							marker:          next,
						}
						adapter.db = probe
						cause := errors.New("fixture replacement storage unavailable")
						writes := 1
						committed := outcome == "success" || outcome == "after-error" || outcome == "after-cancel"
						switch outcome {
						case "success":
							writes = 2
						case "read-error":
							writes = 0
							probe.target = orderCoreV3Table
							probe.readFault = func() error { return cause }
						case "before-error":
							probe.beforeWrite = func() error { return cause }
						case "after-error":
							probe.afterWrite = func() error { return cause }
						case "after-cancel":
							probe.afterWrite = func() error {
								cancel()
								return nil
							}
						}
						err := next.invoke(ctx)
						if outcome == "success" {
							require.NoError(t, err)
							next.verify(t, true)
						} else if outcome == "after-cancel" {
							require.ErrorIs(t, err, context.Canceled)
						} else {
							require.ErrorIs(t, err, cause)
						}
						require.Equal(t, writes, probe.writes)
						require.Zero(t, probe.legacy)
						if !committed {
							assertOrderCreationUnchanged(t, before, owner)
							return
						}
						adapter.db = owner
						old, err := adapter.getDBOrder(t.Context(), previous.order.ID)
						require.NoError(t, err)
						require.Equal(t, acme.StatusInvalid, old.Status)
						if outcome != "success" && next.order.ID != "" {
							_, err = owner.Get(orderCoreV3Table, []byte(next.order.ID))
							require.True(t, storage.IsErrNotFound(err), "unconfirmed successor persisted")
						}
						checkReplacementRelease(t, adapter, owner, previous.order.ID)
					})
				}
			})
		}
	})
}

func checkReplacementRelease(t *testing.T, adapter *DB, owner storage.DB, orderID string) {
	t.Helper()
	before := snapshotPoPContext(t, owner)
	for _, outcome := range []string{"success", "order-error", "index-error", "cancelled"} {
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), popFinalizationContextKey{}, orderID))
		probe := &popFinalizationProbe{
			popContextProbe: &popContextProbe{DB: owner},
			marker:          orderID,
		}
		cause := errors.New("fixture release read unavailable")
		if outcome == "order-error" || outcome == "index-error" {
			probe.target = orderCoreV3Table
			if outcome == "index-error" {
				probe.target = orderReplacementTable
			}
			probe.readFault = func() error { return cause }
		}
		if outcome == "cancelled" {
			cancel()
		}
		adapter.db = probe
		err := adapter.ReleaseOrderReplacement(ctx, orderID)
		if outcome == "success" {
			require.NoError(t, err)
		} else if outcome == "cancelled" {
			require.ErrorIs(t, err, context.Canceled)
		} else {
			require.ErrorIs(t, err, cause)
		}
		cancel()
		require.Zero(t, probe.legacy)
		require.Zero(t, probe.writes)
		assertOrderCreationUnchanged(t, before, owner)
	}
	adapter.db = owner
}
