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

func TestPoPFinalizationExpiryContextLocal(t *testing.T) {
	exercisePoPFinalizationExpiryContext(t, false)
}

func TestPoPFinalizationExpiryContextShared(t *testing.T) {
	exercisePoPFinalizationExpiryContext(t, true)
}

func exercisePoPFinalizationExpiryContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		// Use real expiry, including the server clock exposed by nosql. Three
		// seconds allow fixture preparation; this is not a product timeout.
		expires := time.Now().UTC().Add(3 * time.Second)
		fixture := newPoPFinalizationFixtureWithExpiry(t, adapter, owner, expires)
		var cases []*popFinalizationCase
		for _, name := range []string{"reserve", "signed"} {
			c := fixture.prepare(t, name)
			adapter.EndPoPFinalizer(fixture.order.ID, c.token)
			cases = append(cases, c)
		}
		for {
			now, err := adapter.orderNow(t.Context())
			require.NoError(t, err)
			if !now.Before(expires) {
				break
			}
			timer := time.NewTimer(min(expires.Sub(now), 200*time.Millisecond))
			select {
			case <-timer.C:
			case <-t.Context().Done():
				timer.Stop()
				t.Fatal("expiry fixture cancelled")
			}
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				for _, outcome := range []string{"success", "read-error", "before-error", "after-error"} {
					t.Run(outcome, func(t *testing.T) {
						adapter.db = owner
						c.before.restore(t, owner)
						adapter.popReady = true
						adapter.clearPoPSQLGeneration()
						ctx := context.WithValue(t.Context(), popFinalizationContextKey{}, c)
						probe := &popFinalizationProbe{popContextProbe: &popContextProbe{DB: owner}, marker: c}
						adapter.db = probe
						cause := errors.New("fixture expiry storage unavailable")
						switch outcome {
						case "read-error":
							probe.target = popTraceTable
							probe.readFault = func() error { return cause }
						case "before-error":
							probe.beforeWrite = func() error { return cause }
						case "after-error":
							probe.afterWrite = func() error { return cause }
						}
						_, err := adapter.RefreshPoPOrder(ctx, c.account, c.provisioner, fixture.order.ID)
						if outcome == "success" {
							require.NoError(t, err)
						} else {
							require.ErrorIs(t, err, cause)
						}
						require.Zero(t, probe.legacy)
						writes := 1
						if outcome == "read-error" {
							writes = 0
						}
						require.Equal(t, writes, probe.writes)
						if outcome == "read-error" || outcome == "before-error" {
							c.verify(t, false)
							return
						}
						observer := &DB{db: owner, popCapacity: adapter.popCapacity, popOrderBytes: adapter.popOrderBytes}
						order, err := observer.getPoPDBOrder(t.Context(), fixture.order.ID)
						require.NoError(t, err)
						require.Equal(t, acme.StatusInvalid, order.Status)
						_, err = owner.Get(popActiveTable, popSlotKey(0))
						require.True(t, storage.IsErrNotFound(err))
						trace, err := observer.readPoPTrace(order.ID)
						index, indexErr := observer.readPoPCapacityIndex()
						require.NoError(t, indexErr)
						member, exists := index.Members[order.ID]
						if c.name == "signed" {
							require.NoError(t, err)
							require.Equal(t, popTraceIncident, trace.Phase)
							require.Equal(t, fixture.decision, trace.Decision)
							require.True(t, trace.Engaged)
							require.True(t, exists && member.Incident && !member.Active)
						} else {
							require.True(t, storage.IsErrNotFound(err))
							require.False(t, exists)
						}
					})
				}
			})
		}
	})
}
