// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// A view over the real store hides only the optional capability.
type contextlessStore struct{ storage.DB }

func TestACMEContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := storage.New(driver, filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseACMEContext(t, store)
		})
	}
}

func TestACMEContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close store")
				}
			})
			exerciseACMEContext(t, store)
			adapter, err := New(&authoritydb.DB{DB: store})
			if err != nil {
				t.Fatal(err)
			}
			nonce, err := adapter.CreateNonce(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			value, err := store.Get(nonceTable, []byte(nonce))
			if err != nil {
				t.Fatal(err)
			}
			lock, err := testutil.HoldFixtureRecord(t.Context(), backend.Name, backend.DSN, string(nonceTable), []byte(nonce), value)
			if err != nil {
				t.Fatal("cannot lock nonce row")
			}
			t.Cleanup(func() {
				if err := lock.Close(); err != nil {
					t.Error("cannot release lock")
				}
			})
			// Inject a request deadline while the actual row is locked.
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			if err := adapter.DeleteNonce(ctx, nonce); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("lost cancellation: %v", err)
			}
			if err := lock.Close(); err != nil {
				t.Fatal("cannot release lock")
			}
			got, err := store.Get(nonceTable, []byte(nonce))
			if err != nil || !bytes.Equal(got, value) {
				t.Fatalf("cancelled consumption changed nonce: %v", err)
			}
			if err := adapter.DeleteNonce(t.Context(), nonce); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func exerciseACMEContext(t *testing.T, store storage.DB) {
	t.Helper()
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		var owner storage.DB = store
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: store}
		}
		t.Run(name, func(t *testing.T) {
			adapter, err := New(owner)
			if err != nil {
				t.Fatal(err)
			}
			t.Run("nonce-cancellation-and-consumption", func(t *testing.T) {
				before, err := store.List(nonceTable)
				if err != nil {
					t.Fatal(err)
				}
				cancelled, cancel := context.WithCancel(t.Context())
				cancel()
				nonce, err := adapter.CreateNonce(cancelled)
				if nonce != "" || !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled creation: %v", err)
				}
				after, err := store.List(nonceTable)
				if err != nil || len(before) != len(after) {
					t.Fatalf("cancelled creation wrote a nonce: %v", err)
				}
				nonce, err = adapter.CreateNonce(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				value, err := store.Get(nonceTable, []byte(nonce))
				if err != nil {
					t.Fatal(err)
				}
				var record dbNonce
				if err := json.Unmarshal(value, &record); err != nil || record.ID != string(nonce) || record.CreatedAt.IsZero() {
					t.Fatalf("nonce metadata: %v", err)
				}
				if err := adapter.DeleteNonce(cancelled, nonce); !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled consumption: %v", err)
				}
				got, err := store.Get(nonceTable, []byte(nonce))
				if err != nil || !bytes.Equal(got, value) {
					t.Fatalf("cancelled consumption modified nonce: %v", err)
				}
				var accepted atomic.Int32
				var wg sync.WaitGroup
				for range 8 {
					wg.Go(func() {
						err := adapter.DeleteNonce(t.Context(), nonce)
						if err == nil {
							accepted.Add(1)
							return
						}
						var problem *acme.Error
						if !errors.As(err, &problem) || problem.Type != acme.NewError(acme.ErrorBadNonceType, "").Type {
							if !errors.Is(err, database.ErrTransactionConflict) {
								t.Errorf("unexpected nonce error: %v", err)
							}
						}
					})
				}
				wg.Wait()
				if accepted.Load() != 1 {
					t.Fatalf("nonce accepted %d times", accepted.Load())
				}
			})
			t.Run("conditional-save", func(t *testing.T) {
				id, err := randID()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := store.Del(challengeTable, []byte(id)); err != nil {
						t.Error(err)
					}
				})
				original, changed := map[string]string{"value": "one"}, map[string]string{"value": "two"}
				if err := adapter.save(t.Context(), id, original, nil, "challenge", challengeTable); err != nil {
					t.Fatal(err)
				}
				expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				defer cancel()
				if err := adapter.save(expired, id, changed, original, "challenge", challengeTable); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("save deadline lost: %v", err)
				}
				raw, err := store.Get(challengeTable, []byte(id))
				expected, _ := json.Marshal(original)
				if err != nil || !bytes.Equal(raw, expected) {
					t.Fatalf("cancelled save wrote: %v", err)
				}
				if err := adapter.save(t.Context(), id, changed, original, "challenge", challengeTable); err != nil {
					t.Fatal(err)
				}
				if err := adapter.save(t.Context(), id, original, original, "challenge", challengeTable); err == nil {
					t.Fatal("stale comparison accepted")
				}
				if err := adapter.save(nil, id, original, changed, "challenge", challengeTable); !errors.Is(err, database.ErrInvalidTransaction) {
					t.Fatalf("nil context accepted: %v", err)
				}
			})
		})
	}
	t.Run("missing-capability", func(t *testing.T) {
		adapter, err := New(contextlessStore{store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := adapter.CreateNonce(t.Context()); !errors.Is(err, database.ErrOpNotSupported) {
			t.Fatalf("missing capability not refused: %v", err)
		}
		if err := adapter.DeleteNonce(t.Context(), "absent"); !errors.Is(err, database.ErrOpNotSupported) {
			t.Fatalf("contextless fallback: %v", err)
		}
	})
}
