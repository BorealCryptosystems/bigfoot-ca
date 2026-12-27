// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestPoPChallengeContextLocal(t *testing.T) {
	exercisePoPChallengeContext(t, false)
}

func TestPoPChallengeContextShared(t *testing.T) {
	exercisePoPChallengeContext(t, true)
}

func exercisePoPChallengeContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		fixture := newPoPContextFixture(t, adapter, owner)
		for _, bad := range []bool{false, true} {
			t.Run(fmt.Sprintf("bad-proof-%t", bad), func(t *testing.T) {
				exercisePoPOutcomes(t, fixture, bad)
				exercisePoPReadBoundaries(t, fixture, bad)
			})
		}
		for _, refusal := range []string{"nil", "cancelled", "expired", "foreign-account", "foreign-key", "missing-reader", "missing-updater"} {
			t.Run(refusal, func(t *testing.T) {
				fixture.reset(t)
				probe := &popContextProbe{DB: owner}
				adapter.db = probe
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				account := *fixture.account
				var want error
				switch refusal {
				case "nil":
					ctx = nil
				case "cancelled":
					cancel()
					want = context.Canceled
				case "expired":
					var stop context.CancelFunc
					ctx, stop = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
					defer stop()
					want = context.DeadlineExceeded
				case "foreign-account":
					account.ID = "foreign-account"
				case "foreign-key":
					account.Key = newPoPAccountKey(t)
				case "missing-reader":
					adapter.db = struct{ storage.DB }{owner}
					want = database.ErrOpNotSupported
				case "missing-updater":
					adapter.db = &popContextReadOnly{DB: owner, probe: probe}
					want = database.ErrOpNotSupported
				}
				result, err := fixture.invoke(ctx, fixture.proof, &account)
				if result != nil || err == nil || want != nil && !errors.Is(err, want) {
					t.Fatalf("refusal lost: %v", err)
				}
				if probe.writes != 0 || probe.legacy != 0 {
					t.Fatal("refusal reached a write or legacy capability")
				}
				fixture.verifyState(t, false, false)
			})
		}
	})
}

// Hide only the updater capability while retaining real contextual reads.
type popContextReadOnly struct {
	storage.DB
	probe *popContextProbe
}

func (p *popContextReadOnly) GetBoundedContext(ctx context.Context, table, key []byte, limit int) ([]byte, error) {
	return p.probe.GetBoundedContext(ctx, table, key, limit)
}
func (p *popContextReadOnly) ServerNow(ctx context.Context) (time.Time, error) {
	return p.probe.ServerNow(ctx)
}

func exercisePoPOutcomes(t *testing.T, f *popContextFixture, bad bool) {
	for _, outcome := range []string{"success", "before-error", "before-cancel", "after-error", "after-cancel", "after-error-cancel", "write-and-read-error"} {
		t.Run(outcome, func(t *testing.T) {
			f.reset(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			native := errors.New("fixture write unavailable")
			observation := errors.New("fixture observation unavailable")
			probe := &popContextProbe{DB: f.owner}
			f.adapter.db = probe
			proof := append([]byte(nil), f.proof...)
			if bad {
				proof[0] ^= 1
			}
			committed := outcome == "success" || outcome == "after-error" || outcome == "after-cancel" || outcome == "after-error-cancel" || outcome == "write-and-read-error"
			switch outcome {
			case "before-error":
				probe.beforeWrite = func() error { return native }
			case "before-cancel":
				probe.beforeWrite = func() error {
					cancel()
					return context.Canceled
				}
			case "after-error", "write-and-read-error":
				probe.afterWrite = func() error { return native }
			case "after-cancel":
				probe.afterWrite = func() error {
					cancel()
					return nil
				}
			case "after-error-cancel":
				probe.afterWrite = func() error {
					cancel()
					return native
				}
			}
			if outcome == "write-and-read-error" {
				probe.beforeRead = func(_ int) error {
					if probe.writes > 0 {
						return observation
					}
					return nil
				}
			}
			result, err := f.invoke(ctx, proof, f.account)
			if outcome == "success" {
				expected := acme.StatusValid
				if bad {
					expected = acme.StatusInvalid
				}
				if err != nil || result == nil || result.Status != expected {
					t.Fatalf("successful consumption changed: %v", err)
				}
			} else if err == nil || result != nil {
				t.Fatal("fault was converted to success")
			}
			if (outcome == "before-error" || outcome == "after-error" || outcome == "after-error-cancel" || outcome == "write-and-read-error") && !errors.Is(err, native) {
				t.Fatalf("write cause lost: %v", err)
			}
			if outcome == "write-and-read-error" && !errors.Is(err, observation) {
				t.Fatalf("observation cause lost: %v", err)
			}
			if (outcome == "before-cancel" || outcome == "after-cancel" || outcome == "after-error-cancel") && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation lost: %v", err)
			}
			if probe.writes != 1 || probe.legacy != 0 {
				t.Fatalf("transaction count=%d legacy=%d", probe.writes, probe.legacy)
			}
			if outcome != "write-and-read-error" && !f.adapter.popReady {
				t.Fatal("consistent state was quarantined")
			}
			if outcome == "write-and-read-error" && f.adapter.popReady {
				t.Fatal("unobservable state remained writable")
			}
			f.verifyState(t, committed, bad)
			if committed && f.adapter.popReady {
				f.adapter.db = f.owner
				result, err := f.invoke(t.Context(), f.proof, f.account)
				if err == nil || result != nil {
					t.Fatal("consumed verifier accepted twice")
				}
			}
		})
	}
}

func exercisePoPReadBoundaries(t *testing.T, f *popContextFixture, bad bool) {
	f.reset(t)
	probe := &popContextProbe{DB: f.owner}
	f.adapter.db = probe
	preReads := 0
	probe.beforeWrite = func() error {
		preReads = probe.reads
		return nil
	}
	proof := append([]byte(nil), f.proof...)
	if bad {
		proof[0] ^= 1
	}
	if _, err := f.invoke(t.Context(), proof, f.account); err != nil {
		t.Fatal(err)
	}
	if preReads < 1 || preReads > 64 {
		t.Fatalf("unexpected bounded read count %d", preReads)
	}
	for at := 1; at <= preReads; at++ {
		for _, cancelled := range []bool{false, true} {
			t.Run(fmt.Sprintf("read-%02d-cancel-%t", at, cancelled), func(t *testing.T) {
				f.reset(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				fault := errors.New("fixture read unavailable")
				probe := &popContextProbe{DB: f.owner}
				probe.beforeRead = func(n int) error {
					if n == at {
						if cancelled {
							cancel()
							return context.Canceled
						}
						return fault
					}
					return nil
				}
				f.adapter.db = probe
				result, err := f.invoke(ctx, proof, f.account)
				want := fault
				if cancelled {
					want = context.Canceled
				}
				if result != nil || !errors.Is(err, want) {
					t.Fatalf("read cause lost at %d: %v", at, err)
				}
				if probe.writes != 0 || probe.legacy != 0 {
					t.Fatal("read failure reached mutation or legacy capability")
				}
				if cancelled && !f.adapter.popReady {
					t.Fatal("pre-write cancellation quarantined intact state")
				}
				f.verifyState(t, false, bad)
			})
		}
	}
}
