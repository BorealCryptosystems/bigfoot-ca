// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"testing"
	"time"

	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestOrderCreationContextLocal(t *testing.T) {
	exerciseOrderCreationContext(t, false)
}

func TestOrderCreationContextShared(t *testing.T) {
	exerciseOrderCreationContext(t, true)
}

func exerciseOrderCreationContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		fixture := newOrderCreationFixture(t, adapter, owner)
		for _, kind := range []string{"classic", "bound", "replacement", "pop", "pop-replacement"} {
			t.Run(kind, func(t *testing.T) {
				for _, outcome := range []string{
					"success", "nil", "cancelled", "deadline", "foreign-provisioner",
					"read-error", "read-cancel", "before-error", "before-cancel",
					"cancel-conflict", "cancel-time", "after-error", "after-cancel",
					"after-error-cancel", "missing-reader", "missing-updater",
				} {
					t.Run(outcome, func(t *testing.T) {
						c := fixture.prepare(t, kind)
						runOrderCreationOutcome(t, c, outcome)
					})
				}
			})
		}
	})
}

func runOrderCreationOutcome(t *testing.T, c *orderCreationCase, outcome string) {
	t.Helper()
	f := c.fixture
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), popFinalizationContextKey{}, c))
	defer cancel()
	probe := &popFinalizationProbe{
		popContextProbe: &popContextProbe{DB: f.owner},
		marker:          c,
	}
	f.adapter.db = probe
	cause := errors.New("fixture storage unavailable")
	var want error
	committed, writes := false, 0
	switch outcome {
	case "success":
		committed, writes = true, 1
	case "nil":
		ctx = nil
	case "cancelled":
		cancel()
		want = context.Canceled
	case "deadline":
		var release context.CancelFunc
		ctx, release = context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer release()
		want = context.DeadlineExceeded
	case "foreign-provisioner":
		c.order.ProvisionerID = "foreign"
	case "read-error", "read-cancel":
		probe.target = accountTable
		want = cause
		probe.readFault = func() error {
			if outcome == "read-cancel" {
				cancel()
			}
			return cause
		}
	case "before-error", "before-cancel", "cancel-conflict", "cancel-time":
		writes, want = 1, cause
		if outcome == "cancel-conflict" {
			want = database.ErrCompareFailed
		} else if outcome == "cancel-time" {
			want = database.ErrTimeConditionFailed
		}
		probe.beforeWrite = func() error {
			if outcome != "before-error" {
				cancel()
			}
			return want
		}
	case "after-error", "after-cancel", "after-error-cancel":
		committed, writes = true, 1
		if outcome != "after-cancel" {
			want = cause
		}
		probe.afterWrite = func() error {
			if outcome != "after-error" {
				cancel()
			}
			return want
		}
	case "missing-reader":
		f.adapter.db = orderCreationNoReader{DB: f.owner}
		want = database.ErrOpNotSupported
	case "missing-updater":
		f.adapter.db = &popContextReadOnly{DB: f.owner, probe: probe.popContextProbe}
		want = database.ErrOpNotSupported
	}
	err := c.invoke(ctx)
	if outcome == "success" || outcome == "after-cancel" {
		require.NoError(t, err, "confirmed commit must remain successful")
	} else {
		require.Error(t, err)
		if want != nil {
			require.ErrorIs(t, err, want)
		}
		if ctx != nil && ctx.Err() != nil {
			require.ErrorIs(t, err, ctx.Err())
		}
	}
	require.Equal(t, writes, probe.writes, "transaction repeated or omitted")
	require.Zero(t, probe.legacy, "context-free storage fallback")
	c.verify(t, committed)
}
