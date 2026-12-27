// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestBoundedScanContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := storage.New(driver, filepath.Join(t.TempDir(), "scan.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseBoundedScanContext(t, raw)
			exerciseMaintenanceScanContext(t, raw)
		})
	}
}

func TestBoundedScanContextShared(t *testing.T) {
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
			exerciseBoundedScanContext(t, raw)
		})
	}
}

func exerciseBoundedScanContext(t *testing.T, raw storage.DB) {
	table := []byte("scan_context_test")
	if err := raw.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := raw.DeleteTable(table); err != nil {
			t.Error(err)
		}
	}()
	for i := 0; i < 33; i++ {
		if err := raw.Set(table, []byte(fmt.Sprintf("k%02d", i)), []byte("ok")); err != nil {
			t.Fatal(err)
		}
	}
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		owner := raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			db := &DB{db: owner}
			page, err := db.boundedPage(t.Context(), table, nil, 2)
			if err != nil || len(page) != 32 {
				t.Fatalf("bounded page differs: %v", err)
			}
			for i, entry := range page {
				if string(entry.Key) != fmt.Sprintf("k%02d", i) || string(entry.Value) != "ok" {
					t.Fatal("page order or content differs")
				}
			}
			page, err = db.boundedPage(t.Context(), table, page[31].Key, 2)
			if err != nil || len(page) != 1 || string(page[0].Key) != "k32" {
				t.Fatalf("cursor page differs: %v", err)
			}
			page, err = db.boundedPage(t.Context(), table, page[0].Key, 2)
			if err != nil || len(page) != 0 {
				t.Fatalf("terminal page differs: %v", err)
			}
			page, err = db.boundedPage(t.Context(), table, nil, 4<<20)
			if err != nil || len(page) != 8 {
				t.Fatalf("aggregate page budget differs: %v", err)
			}
			for _, limit := range []int{-1, 0, 1, boundedReadPageBytes + 1} {
				if page, err := db.boundedPage(t.Context(), table, nil, limit); err == nil || page != nil {
					t.Fatal("invalid limit or oversized value accepted")
				}
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer release()
			for _, ctx := range []context.Context{canceled, expired} {
				if page, err := db.boundedPage(ctx, table, nil, 2); page != nil || !errors.Is(err, ctx.Err()) {
					t.Fatalf("scan cancellation lost: %v", err)
				}
			}
			if page, err := db.boundedPage(nil, table, nil, 2); page != nil || err == nil {
				t.Fatal("missing context accepted")
			}
			for _, scenario := range []string{"cancel", "failure", "both"} {
				t.Run(scenario, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					failure := errors.New("injected scan observation failure")
					probe := &orderPageContextProbe{orderPageContextless: orderPageContextless{owner}}
					if scenario != "failure" {
						probe.cancel = cancel
					}
					if scenario != "cancel" {
						probe.failure = failure
					}
					db.db = probe
					defer func() { db.db = owner }()
					page, err := db.boundedPage(ctx, table, nil, 2)
					if page != nil || err == nil || probe.calls != 1 {
						t.Fatalf("partial page or repeated read: %v", err)
					}
					if probe.cancel != nil && !errors.Is(err, context.Canceled) {
						t.Fatal("cancellation cause lost")
					}
					if probe.failure != nil && !errors.Is(err, failure) {
						t.Fatal("storage error lost")
					}
				})
			}
			db.db = orderPageContextless{owner}
			if _, err := db.boundedPage(t.Context(), table, nil, 2); !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatalf("missing capability bypassed: %v", err)
			}
		})
	}
}

// Inject an observation failure only after the real driver has returned.
// Embedding the actual owner preserves all of its other nosql capabilities.
type maintenanceScanProbe struct {
	*authoritydb.DB
	pageFailure   error
	markerFailure error
	cancel        context.CancelFunc
	pages         int
	writes        int
}

func (s *maintenanceScanProbe) ListPageContext(ctx context.Context, bucket, after []byte, limit, maxValue int) ([]*database.Entry, error) {
	s.pages++
	page, err := s.DB.ListPageContext(ctx, bucket, after, limit, maxValue)
	if s.cancel != nil {
		s.cancel()
	}
	return database.FinishContextPage(ctx, page, errors.Join(err, s.pageFailure))
}

func (s *maintenanceScanProbe) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	value, err := s.DB.GetBoundedContext(ctx, bucket, key, limit)
	return database.FinishContextRead(ctx, value, errors.Join(err, s.markerFailure))
}

func (s *maintenanceScanProbe) Update(tx *database.Tx) error {
	s.writes++
	return s.DB.Update(tx)
}

func (s *maintenanceScanProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	s.writes++
	return s.DB.UpdateContext(ctx, tx)
}

func exerciseMaintenanceScanContext(t *testing.T, raw storage.DB) {
	owner := &authoritydb.DB{DB: raw}
	if _, err := newMigratedACMEStore(t, owner); err != nil {
		t.Fatal(err)
	}
	db, err := NewForOfflineV3IndexAudit(t.Context(), owner, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	operations := []struct {
		name string
		run  func(context.Context) error
	}{
		{
			name: "slh-index",
			run: func(ctx context.Context) error {
				_, err := db.CheckSLHProcessingIndexPage(ctx, nil, 32)
				return err
			},
		},
		{
			name: "slh-audit",
			run:  func(ctx context.Context) error { return db.AuditSLHProcessingIndex(ctx, false) },
		},
		{
			name: "compact-audit",
			run:  func(ctx context.Context) error { return db.AuditOrderV3CompactIndex(ctx, false) },
		},
		{
			name: "retained-cleanup",
			run: func(ctx context.Context) error {
				_, err := db.CleanupRetainedOrdersV3(ctx, 32)
				return err
			},
		},
		{
			name: "orphan-cleanup",
			run: func(ctx context.Context) error {
				_, err := db.CleanupOrderV3OrphanDetails(ctx, 32)
				return err
			},
		},
	}
	for _, op := range operations {
		t.Run(op.name, func(t *testing.T) {
			for _, scenario := range []string{"empty", "entry-canceled", "entry-expired", "marker-failed", "page-failed", "page-canceled", "page-both"} {
				t.Run(scenario, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					failure := errors.New("injected maintenance observation failure")
					probe := &maintenanceScanProbe{DB: owner}
					switch scenario {
					case "entry-canceled":
						cancel()
					case "entry-expired":
						var release context.CancelFunc
						ctx, release = context.WithDeadline(ctx, time.Now().Add(-time.Second))
						defer release()
					case "marker-failed":
						probe.markerFailure = failure
					case "page-failed":
						probe.pageFailure = failure
					case "page-canceled":
						probe.cancel = cancel
					case "page-both":
						probe.cancel = cancel
						probe.pageFailure = failure
					}
					db.db = probe
					defer func() { db.db = owner }()
					err := op.run(ctx)
					if scenario == "empty" {
						if err != nil || probe.pages == 0 {
							t.Fatalf("empty scan failed: %v", err)
						}
					} else if err == nil {
						t.Fatal("failed scan reported success")
					}
					if ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
						t.Fatalf("maintenance cancellation lost: %v", err)
					}
					if (probe.markerFailure != nil || probe.pageFailure != nil) && !errors.Is(err, failure) {
						t.Fatalf("maintenance storage error lost: %v", err)
					}
					if probe.writes != 0 {
						t.Fatal("empty or failed scan changed storage")
					}
					if scenario != "empty" && probe.pages > 1 {
						t.Fatal("failed observation was repeated")
					}
				})
			}
		})
	}
}
