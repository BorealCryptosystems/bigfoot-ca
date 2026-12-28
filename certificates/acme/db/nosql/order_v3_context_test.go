// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestOrderV3ContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := storage.New(driver, filepath.Join(t.TempDir(), "orders.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseOrderV3Context(t, raw)
		})
	}
}

func TestOrderV3ContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			raw, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated store")
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error("cannot close isolated store")
				}
			})
			exerciseOrderV3Context(t, raw)
		})
	}
}

func exerciseOrderV3Context(t *testing.T, raw storage.DB) {
	t.Helper()
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		var owner storage.DB = raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			store, err := newMigratedACMEStore(t, owner)
			if err != nil {
				t.Fatal(err)
			}
			order := testV3Order(t, store, "context-order-"+name)
			got, err := store.GetOrder(t.Context(), order.ID)
			if err != nil || got == nil || got.ID != order.ID || got.AccountID != order.AccountID || got.Status != order.Status {
				t.Fatalf("stored order changed: %v", err)
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer release()
			for _, ctx := range []context.Context{cancelled, expired} {
				for _, id := range []string{order.ID, "missing-context-order"} {
					got, err := store.GetOrder(ctx, id)
					if got != nil || !errors.Is(err, ctx.Err()) || storage.IsErrNotFound(err) {
						t.Fatalf("order cancellation lost: %v", err)
					}
				}
			}
			if got, err := store.GetOrder(nil, order.ID); got != nil || err == nil {
				t.Fatal("nil context accepted")
			}
			for _, scenario := range []string{"cancel-final-read", "missing-final-state"} {
				t.Run(scenario, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					state, err := raw.Get(orderStateV3Table, []byte(order.ID))
					if err != nil {
						t.Fatal(err)
					}
					intercept := &orderSnapshotTransitionDB{DB: owner}
					intercept.transition = func() error {
						if scenario == "cancel-final-read" {
							cancel()
							return nil
						}
						return raw.Del(orderStateV3Table, []byte(order.ID))
					}
					store.db = intercept
					t.Cleanup(func() {
						store.db = owner
						if err := raw.Set(orderStateV3Table, []byte(order.ID), state); err != nil {
							t.Error(err)
						}
					})
					got, err := store.GetOrder(ctx, order.ID)
					cause := database.ErrNotFound
					if scenario == "cancel-final-read" {
						cause = context.Canceled
					}
					if got != nil || !errors.Is(err, cause) || errors.Is(err, errOrderV3SnapshotChanged) || intercept.stateReads != 2 {
						t.Fatalf("storage error retried or cause lost: reads=%d error=%v", intercept.stateReads, err)
					}
				})
			}
			t.Run("bounded-detail", func(t *testing.T) {
				reader := owner.(database.ContextBoundedReader)
				data := []byte(`{"version":3,"orderID":"public-detail-fixture"}`)
				digest := sha256.Sum256(data)
				key, err := orderV3DetailKey(order.ID, digest)
				if err != nil {
					t.Fatal(err)
				}
				if err := raw.Set(orderProblemV3Table, key, data); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := raw.Del(orderProblemV3Table, key); err != nil {
						t.Error(err)
					}
				})
				got, err := readOrderV3Detail(t.Context(), reader, orderProblemV3Table, order.ID, digest)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("detail differs: %v", err)
				}
				if got, err := readOrderV3Detail(cancelled, reader, orderProblemV3Table, order.ID, digest); got != nil || !errors.Is(err, context.Canceled) {
					t.Fatalf("detail cancellation lost: %v", err)
				}
				if err := raw.Set(orderProblemV3Table, key, []byte("corrupt")); err != nil {
					t.Fatal(err)
				}
				if got, err := readOrderV3Detail(t.Context(), reader, orderProblemV3Table, order.ID, digest); got != nil || err == nil {
					t.Fatal("changed detail accepted")
				}
				if err := raw.Del(orderProblemV3Table, key); err != nil {
					t.Fatal(err)
				}
				if got, err := readOrderV3Detail(t.Context(), reader, orderProblemV3Table, order.ID, digest); got != nil || !storage.IsErrNotFound(err) {
					t.Fatalf("detail absence lost: %v", err)
				}
			})
			t.Run("missing-capability", func(t *testing.T) {
				store.db = contextlessStore{owner}
				defer func() { store.db = owner }()
				if _, err := store.GetOrder(t.Context(), order.ID); !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatalf("missing context capability bypassed: %v", err)
				}
			})
		})
	}
}
