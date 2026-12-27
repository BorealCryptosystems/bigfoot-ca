// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// This view hides only the page capability while retaining the actual reader.
type orderPageContextless struct{ storage.DB }

func (s orderPageContextless) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return s.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

// The probe injects cancellation or an observation error after a real page.
type orderPageContextProbe struct {
	orderPageContextless
	cancel  context.CancelFunc
	failure error
	calls   int
}

func (s *orderPageContextProbe) ListPageContext(ctx context.Context, bucket, after []byte, limit, maxValue int) ([]*database.Entry, error) {
	s.calls++
	page, err := s.DB.(database.ContextPager).ListPageContext(ctx, bucket, after, limit, maxValue)
	if s.cancel != nil {
		s.cancel()
	}
	return database.FinishContextPage(ctx, page, errors.Join(err, s.failure))
}

func TestAccountOrderPageContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := storage.New(driver, filepath.Join(t.TempDir(), "pages.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseAccountOrderPageContext(t, raw)
		})
	}
}
func TestAccountOrderPageContextShared(t *testing.T) {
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
			exerciseAccountOrderPageContext(t, raw)
		})
	}
}
func exerciseAccountOrderPageContext(t *testing.T, raw storage.DB) {
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		owner := raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			db, err := newMigratedACMEStore(t, owner)
			if err != nil {
				t.Fatal(err)
			}
			account := "pagectx-" + name
			now := time.Now().UTC().Truncate(time.Second)
			order := &dbOrder{
				ID:            "page-" + name,
				AccountID:     account,
				ProvisionerID: "pages",
				CreatedAt:     now,
				ExpiresAt:     now.Add(time.Hour),
				Status:        acme.StatusPending,
			}
			putIndexedOrder(t, db, order)
			ids, cursor, err := db.GetAccountOrderPage(t.Context(), account, nil, 1)
			if err != nil || len(ids) != 1 || ids[0] != order.ID || len(cursor) == 0 {
				t.Fatalf("stored page differs: %v", err)
			}
			ids, next, err := db.GetAccountOrderPage(t.Context(), account, cursor, 1)
			if err != nil || len(ids) != 0 || len(next) != 0 {
				t.Fatalf("terminal page differs: %v", err)
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer release()
			for _, ctx := range []context.Context{canceled, expired} {
				ids, next, err := db.GetAccountOrderPage(ctx, account, nil, 1)
				if ids != nil || next != nil || !errors.Is(err, ctx.Err()) {
					t.Fatalf("page cancellation lost: %v", err)
				}
			}
			for _, scenario := range []string{"cancel-page", "failed-page", "failed-and-canceled", "cancel-empty-page"} {
				t.Run(scenario, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					native := errors.New("injected page observation failure")
					probe := &orderPageContextProbe{orderPageContextless: orderPageContextless{owner}}
					after := []byte(nil)
					if scenario != "failed-page" {
						probe.cancel = cancel
					}
					if scenario == "failed-page" || scenario == "failed-and-canceled" {
						probe.failure = native
					}
					if scenario == "cancel-empty-page" {
						after = cursor
					}
					db.db = probe
					ids, next, err := db.GetAccountOrderPage(ctx, account, after, 1)
					db.db = owner
					if ids != nil || next != nil || err == nil || probe.calls != 1 {
						t.Fatalf("partial page or repeated observation: %v", err)
					}
					if probe.cancel != nil && !errors.Is(err, context.Canceled) {
						t.Fatalf("cancellation lost: %v", err)
					}
					if probe.failure != nil && !errors.Is(err, native) {
						t.Fatalf("native error lost: %v", err)
					}
				})
			}
			t.Run("missing-capability", func(t *testing.T) {
				db.db = orderPageContextless{owner}
				defer func() { db.db = owner }()
				if _, _, err := db.GetAccountOrderPage(t.Context(), account, nil, 1); !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatalf("missing page capability bypassed: %v", err)
				}
			})
		})
	}
}
