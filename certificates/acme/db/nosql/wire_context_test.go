// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestWireCompletionContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := storage.New(driver, filepath.Join(t.TempDir(), "wire.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseWireCompletionContext(t, store)
		})
	}
}

func TestWireCompletionContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated Wire store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close isolated Wire store")
				}
			})
			exerciseWireCompletionContext(t, store)
		})
	}
}

func exerciseWireCompletionContext(t *testing.T, raw storage.DB) {
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		owner := raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			for _, kind := range []acme.ChallengeType{acme.WIREOIDC01, acme.WIREDPOP01} {
				t.Run(string(kind), func(t *testing.T) {
					fixture := newWireStorageFixture(t, owner, kind)
					control := &wireContextProbe{DB: owner}
					fixture.store.db = control
					if err := fixture.store.CompleteWireChallenge(t.Context(), &fixture.challenge, fixture.provisionerID, fixture.orderID, fixture.claims); err != nil {
						t.Fatal(err)
					}
					fixture.assertResult(t, true)
					if control.updates != 1 || control.reads == 0 || control.reads > 64 {
						t.Fatal("unexpected completion storage path")
					}
					reads := control.reads
					fixture.reset(t)
					for _, scenario := range []string{
						"success", "nil-context", "pre-cancel", "expired", "before-write-cancel",
						"before-write-error", "after-commit-cancel", "after-commit-error-confirmed",
						"after-commit-error-cancelled", "after-commit-error-unobservable", "missing-reader",
						"missing-updater", "binding-conflict", "foreign-order", "foreign-account",
						"foreign-provisioner", "foreign-authorization", "oversized-claims",
					} {
						t.Run(scenario, func(t *testing.T) { exerciseWireCompletionCase(t, fixture, scenario) })
					}
					// Exercise each actual pre-commit read in the successful path. The corpus
					// is bounded above; these are storage checks, not claims about all schedules.
					for index := 1; index <= reads; index++ {
						for _, mode := range []string{"cancel", "failure"} {
							t.Run(fmt.Sprintf("read-%02d-%s", index, mode), func(t *testing.T) {
								fixture.reset(t)
								ctx, cancel := context.WithCancel(t.Context())
								defer cancel()
								probe := &wireContextProbe{DB: owner}
								probe.afterRead = func(current int, _ []byte) error {
									if current == index {
										if mode == "cancel" {
											cancel()
										} else {
											return errWireInjectedRead
										}
									}
									return nil
								}
								fixture.store.db = probe
								err := fixture.store.CompleteWireChallenge(ctx, &fixture.challenge, fixture.provisionerID, fixture.orderID, fixture.claims)
								want := errWireInjectedRead
								if mode == "cancel" {
									want = context.Canceled
								}
								if !errors.Is(err, want) {
									t.Fatalf("read %d lost cause: %v", index, err)
								}
								if probe.updates != 0 || probe.legacyReads != 0 || probe.legacyUpdates != 0 {
									t.Fatal("read failure wrote or bypassed context")
								}
								fixture.assertResult(t, false)
							})
						}
					}
					fixture.reset(t)
				})
			}
		})
	}
}

func exerciseWireCompletionCase(t *testing.T, f *wireStorageFixture, scenario string) {
	t.Helper()
	f.reset(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	challenge := f.challenge
	orderID, provisionerID, claims := f.orderID, f.provisionerID, f.claims
	probe := &wireContextProbe{DB: f.owner}
	f.store.db = probe
	var want error
	invalid := false
	updates := 1
	committed := scenario == "success" || strings.HasPrefix(scenario, "after-commit-")
	switch scenario {
	case "nil-context":
		ctx = nil
		invalid = true
		updates = 0
	case "pre-cancel":
		cancel()
		want = context.Canceled
		updates = 0
	case "expired":
		var release context.CancelFunc
		ctx, release = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer release()
		want = context.DeadlineExceeded
		updates = 0
	case "before-write-cancel":
		probe.beforeUpdate = func() error { cancel(); return nil }
		want = context.Canceled
	case "before-write-error":
		probe.beforeUpdate = func() error { return errWireInjectedWrite }
		want = errWireInjectedWrite
	case "after-commit-cancel":
		probe.afterUpdate = func() error { cancel(); return nil }
	case "after-commit-error-confirmed":
		probe.afterUpdate = func() error { return errWireInjectedWrite }
	case "after-commit-error-cancelled":
		probe.afterUpdate = func() error { cancel(); return errWireInjectedWrite }
		want = errWireInjectedWrite
	case "after-commit-error-unobservable":
		probe.afterUpdate = func() error { return errWireInjectedWrite }
		probe.afterRead = func(_ int, _ []byte) error {
			if probe.updates != 0 {
				return errWireInjectedRead
			}
			return nil
		}
		want = errWireInjectedWrite
	case "missing-reader":
		f.store.db = contextlessStore{f.owner}
		want = database.ErrOpNotSupported
		updates = 0
	case "missing-updater":
		f.store.db = accountContextReaderOnly{f.owner}
		want = database.ErrOpNotSupported
		updates = 0
	case "binding-conflict":
		probe.beforeUpdate = func() error { return f.conflict(t) }
		want = database.ErrCompareFailed
	case "foreign-order":
		orderID = "foreign-order"
		invalid = true
		updates = 0
	case "foreign-account":
		challenge.AccountID = "foreign-account"
		invalid = true
		updates = 0
	case "foreign-provisioner":
		provisionerID = "acme/foreign"
		invalid = true
		updates = 0
	case "foreign-authorization":
		challenge.AuthorizationID = "foreign-authorization"
		invalid = true
		updates = 0
	case "oversized-claims":
		claims = map[string]any{"large": strings.Repeat("x", maxWireTokenRecordBytes)}
		invalid = true
		updates = 0
	}
	err := f.store.CompleteWireChallenge(ctx, &challenge, provisionerID, orderID, claims)
	if invalid {
		if err == nil {
			t.Fatal("invalid completion accepted")
		}
	} else if want != nil {
		if !errors.Is(err, want) {
			t.Fatalf("lost cause: %v; want %v", err, want)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	if scenario == "after-commit-error-cancelled" && !errors.Is(err, context.Canceled) {
		t.Fatalf("post-commit cancellation lost: %v", err)
	}
	if scenario == "after-commit-error-unobservable" && !errors.Is(err, errWireInjectedRead) {
		t.Fatalf("post-commit read error lost: %v", err)
	}
	if probe.updates != updates || probe.legacyReads != 0 || probe.legacyUpdates != 0 {
		t.Fatalf("storage calls: updates=%d want=%d legacy reads=%d updates=%d", probe.updates, updates, probe.legacyReads, probe.legacyUpdates)
	}
	f.assertResult(t, committed)
}
