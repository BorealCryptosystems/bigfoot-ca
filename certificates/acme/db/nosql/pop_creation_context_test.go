// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"testing"

	storage "github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"
)

func TestPoPCreationReadContextLocal(t *testing.T) {
	exercisePoPCreationReadContext(t, false)
}

func TestPoPCreationReadContextShared(t *testing.T) {
	exercisePoPCreationReadContext(t, true)
}

func exercisePoPCreationReadContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		f := newOrderCreationFixture(t, adapter, owner)
		for _, table := range [][]byte{popMetadataTable, popAccountActiveTable, popActiveTable, orderCoreV3Table} {
			for _, outcome := range []string{"error", "cancel"} {
				t.Run(string(table)+"/"+outcome, func(t *testing.T) {
					c := f.prepare(t, "pop")
					ctx, cancel := context.WithCancel(context.WithValue(t.Context(), popFinalizationContextKey{}, c))
					defer cancel()
					cause := errors.New("fixture PoP creation read unavailable")
					probe := &popFinalizationProbe{
						popContextProbe: &popContextProbe{DB: owner},
						marker:          c,
						target:          table,
						readFault: func() error {
							if outcome == "cancel" {
								cancel()
								return context.Canceled
							}
							return cause
						},
					}
					adapter.db = probe
					err := c.invoke(ctx)
					if outcome == "cancel" {
						require.ErrorIs(t, err, context.Canceled)
						require.True(t, adapter.popReady, "request cancellation closed the PoP gate")
					} else {
						require.ErrorIs(t, err, cause)
					}
					require.Zero(t, probe.writes)
					require.Zero(t, probe.legacy)
					c.verify(t, false)
				})
			}
		}
	})
}
