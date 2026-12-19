// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

func mtcLifecycleTestOrder(t testing.TB, db *DB) *acme.Order {
	t.Helper()
	if db.mtcLifecycleReplayLimit == 0 {
		if err := db.SetMTCLifecycleReplayLimit(64); err != nil {
			t.Fatal(err)
		}
	}
	order := &acme.Order{
		AccountID: "account", ProvisionerID: "provisioner",
		Status: acme.StatusReady, ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := db.CreateOrder(context.Background(), order); err != nil {
		t.Fatal(err)
	}
	return order
}

func mtcLifecycleTestBinding() (acme.MTCOrderBinding,
	acme.MTCLifecycleBinding,
) {
	csrHash := sha256.Sum256([]byte("CSR DER"))
	return acme.MTCOrderBinding{
			RequestID: sha256.Sum256([]byte("one order request")),
			CSRHash:   csrHash,
		}, acme.MTCLifecycleBinding{
			Version:        1,
			Operation:      "renew",
			CAIdentity:     "oid/1.3.6.1.4.1.32473.1",
			PreviousOrigin: "oid/1.3.6.1.4.1.32473.1.0.1",
			PreviousIndex:  0,
			CSRHash:        csrHash,
		}
}

func mtcLifecycleTestJTI(seed byte) string {
	bytes := make([]byte, 16)
	for i := range bytes {
		bytes[i] = seed
	}
	return base64.RawURLEncoding.EncodeToString(bytes)
}

func TestCreateOrderPreservesPendingWithoutOrderLockCycle(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			first := &acme.Order{
				AccountID: "account", ProvisionerID: "provisioner",
				Status: acme.StatusPending, ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := db.CreateOrder(context.Background(), first); err != nil {
				t.Fatal(err)
			}
			second := mtcLifecycleTestOrder(t, db)
			if second.ID == first.ID {
				t.Fatal("different orders received the same ID")
			}
			updated, err := db.GetOrder(context.Background(), first.ID)
			if err != nil || updated.Status != acme.StatusPending {
				t.Fatalf("account order listing mutated persisted status: %v, %v", updated, err)
			}
			ids, err := db.GetOrdersByAccountID(context.Background(), first.AccountID)
			if err != nil || len(ids) != 1 || ids[0] != first.ID {
				t.Fatalf("pending order was not indexed: %v, %v", ids, err)
			}
		})
	}
}

func TestGetOrderRejectsCorruptLifecycleBinding(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			order := mtcLifecycleTestOrder(t, db)
			persisted, err := db.getDBOrder(context.Background(), order.ID)
			if err != nil {
				t.Fatal(err)
			}
			_, lifecycle := mtcLifecycleTestBinding()
			persisted.MTCLifecycle = &lifecycle
			encoded, err := json.Marshal(persisted)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(orderTable, []byte(order.ID), encoded); err != nil {
				t.Fatal(err)
			}
			if _, err := db.GetOrder(context.Background(), order.ID); err == nil {
				t.Fatal("corrupt lifecycle order accepted")
			}
		})
	}
}

func TestReserveMTCLifecycleOrderAtomicAndPersistent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "acme.db")
			store, err := nosql.New(driver, path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			order := mtcLifecycleTestOrder(t, db)
			binding, lifecycle := mtcLifecycleTestBinding()
			ctx := context.Background()
			expires := time.Now().Add(time.Minute)
			reserve := func(jti string,
				requested acme.MTCLifecycleBinding,
			) (*acme.Order, error) {
				return db.ReserveMTCLifecycleOrder(ctx, order.ID,
					"account", "provisioner", binding, requested,
					jti, expires)
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID, "account",
				"provisioner", binding); err != nil {
				t.Fatal(err)
			}
			if _, err := reserve(mtcLifecycleTestJTI(1), lifecycle); err == nil {
				t.Fatal("ordinary MTC reservation upgraded to proved lifecycle")
			}
			second := mtcLifecycleTestOrder(t, db)
			order = second
			if _, err := db.ReserveMTCLifecycleOrder(ctx, order.ID,
				"foreign", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(1), expires); err == nil {
				t.Fatal("foreign account reserved lifecycle order")
			}
			reserved, err := reserve(mtcLifecycleTestJTI(1), lifecycle)
			if err != nil || reserved.MTC == nil ||
				reserved.MTCLifecycle == nil ||
				*reserved.MTCLifecycle != lifecycle {
				t.Fatalf("atomic lifecycle reservation: %v, %v", reserved, err)
			}
			if _, err := reserve(mtcLifecycleTestJTI(1), lifecycle); err != nil {
				t.Fatalf("same proof cannot retry: %v", err)
			}
			if _, err := reserve(mtcLifecycleTestJTI(2), lifecycle); err != nil {
				t.Fatalf("new proof cannot retry same intent: %v", err)
			}
			changed := lifecycle
			changed.Operation = "rekey"
			if _, err := reserve(mtcLifecycleTestJTI(3), changed); err == nil {
				t.Fatal("reserved operation changed")
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID, "account",
				"provisioner", binding); err == nil {
				t.Fatal("ordinary MTC path bypassed lifecycle proof")
			}
			altered := *reserved
			altered.MTCLifecycle = &changed
			if err := db.UpdateOrder(ctx, &altered); err == nil {
				t.Fatal("lifecycle binding changed through UpdateOrder")
			}
			collision := mtcLifecycleTestOrder(t, db)
			if _, err := db.ReserveMTCLifecycleOrder(ctx, collision.ID,
				"account", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(1), expires); err == nil {
				t.Fatal("proof identifier reused for another order")
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = nosql.New(driver, path)
			if err != nil {
				t.Fatal(err)
			}
			db, err = newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetMTCLifecycleReplayLimit(64); err != nil {
				t.Fatal(err)
			}
			restored, err := db.GetOrder(ctx, order.ID)
			if err != nil || restored.MTCLifecycle == nil ||
				*restored.MTCLifecycle != lifecycle {
				t.Fatalf("lifecycle intent lost after restart: %v, %v",
					restored, err)
			}
			if _, err := db.ReserveMTCLifecycleOrder(ctx, order.ID,
				"account", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(1), expires); err != nil {
				t.Fatalf("durable proof identifier lost: %v", err)
			}
		})
	}
}

func TestMTCLifecycleReplayCapacityPrunesExpiredRows(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			first := mtcLifecycleTestOrder(t, db)
			if err := db.SetMTCLifecycleReplayLimit(1); err != nil {
				t.Fatal(err)
			}
			binding, lifecycle := mtcLifecycleTestBinding()
			ctx := context.Background()
			expiry := time.Now().Add(time.Minute)
			if _, err := db.ReserveMTCLifecycleOrder(ctx, first.ID,
				"account", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(1), expiry); err != nil {
				t.Fatal(err)
			}
			second := mtcLifecycleTestOrder(t, db)
			_, err = db.ReserveMTCLifecycleOrder(ctx, second.ID,
				"account", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(2), expiry)
			if err == nil {
				t.Fatal("unexpired replay capacity was exceeded")
			}
			problem, ok := err.(*acme.Error)
			if !ok || problem.StatusCode() != 500 ||
				problem.Detail != "MTC lifecycle replay capacity is exhausted" {
				t.Fatalf("saturation was not diagnosed: %v", err)
			}
			response := httptest.NewRecorder()
			problem.Render(response, httptest.NewRequest("POST", "/acme/order", nil))
			var wire struct {
				Detail string `json:"detail"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &wire); err != nil ||
				response.Code != 500 || wire.Detail != problem.Detail {
				t.Fatalf("ACME response concealed capacity: %d, %q, %v",
					response.Code, response.Body.String(), err)
			}
			if _, err := db.ReserveMTCLifecycleOrder(ctx, first.ID,
				"account", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(1), expiry); err != nil {
				t.Fatalf("same proof was not idempotent at capacity: %v", err)
			}
			rows, err := store.List(mtcLifecycleReplayTable)
			if err != nil || len(rows) != 1 {
				t.Fatalf("expected one durable replay row: %d, %v", len(rows), err)
			}
			if rows[0] == nil {
				t.Fatal("active replay row was removed")
			}
			firstKey := string(rows[0].Key)
			var expired mtcLifecycleReplay
			if err := json.Unmarshal(rows[0].Value, &expired); err != nil {
				t.Fatal(err)
			}
			expired.ExpiresAt = time.Now().Add(-time.Minute)
			encoded, err := json.Marshal(expired)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(mtcLifecycleReplayTable,
				rows[0].Key, encoded); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ReserveMTCLifecycleOrder(ctx, second.ID,
				"account", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(2), expiry); err != nil {
				t.Fatalf("expired replay row was not pruned: %v", err)
			}
			rows, err = store.List(mtcLifecycleReplayTable)
			if err != nil || len(rows) != 1 ||
				string(rows[0].Key) == firstKey {
				t.Fatalf("replay pruning did not retain one current row: %d, %v",
					len(rows), err)
			}
		})
	}
}

func TestMTCLifecycleReplayLimitReconcilesExpiredRowsAfterRestart(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "acme.db")
			store, err := nosql.New(driver, path)
			if err != nil {
				t.Fatal(err)
			}
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetMTCLifecycleReplayLimit(3); err != nil {
				t.Fatal(err)
			}
			binding, lifecycle := mtcLifecycleTestBinding()
			for index := byte(1); index <= 2; index++ {
				order := mtcLifecycleTestOrder(t, db)
				if _, err := db.ReserveMTCLifecycleOrder(context.Background(),
					order.ID, "account", "provisioner", binding, lifecycle,
					mtcLifecycleTestJTI(index), time.Now().Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = nosql.New(driver, path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			db, err = newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetMTCLifecycleReplayLimit(1); err == nil {
				t.Fatal("active replay rows exceeded the lowered limit")
			}
			rows, err := store.List(mtcLifecycleReplayTable)
			if err != nil || len(rows) != 2 {
				t.Fatalf("replay rows changed after refusal: %d, %v", len(rows), err)
			}
			var first mtcLifecycleReplay
			if err := json.Unmarshal(rows[0].Value, &first); err != nil {
				t.Fatal(err)
			}
			first.ExpiresAt = time.Now().Add(-time.Minute)
			encoded, err := json.Marshal(first)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(mtcLifecycleReplayTable, rows[0].Key, encoded); err != nil {
				t.Fatal(err)
			}
			if err := db.SetMTCLifecycleReplayLimit(1); err != nil {
				t.Fatalf("expired replay row blocked startup: %v", err)
			}
			rows, err = store.List(mtcLifecycleReplayTable)
			if err != nil || len(rows) != 1 {
				t.Fatalf("expired row was not removed: %d, %v", len(rows), err)
			}
		})
	}
}

func TestReserveMTCLifecycleOrderConcurrent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			order := mtcLifecycleTestOrder(t, db)
			binding, lifecycle := mtcLifecycleTestBinding()
			var wg sync.WaitGroup
			outcomes := make(chan error, 16)
			for i := range 16 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := db.ReserveMTCLifecycleOrder(
						context.Background(), order.ID, "account", "provisioner",
						binding, lifecycle, mtcLifecycleTestJTI(byte(i+1)),
						time.Now().Add(time.Minute))
					outcomes <- err
				}()
			}
			wg.Wait()
			close(outcomes)
			for err := range outcomes {
				if err != nil {
					t.Fatal(err)
				}
			}
			entries, err := store.List(mtcLifecycleReplayTable)
			if err != nil || len(entries) != 16 {
				t.Fatalf("concurrent replay rows: %d, %v", len(entries), err)
			}
		})
	}
}

func TestReserveMTCLifecycleOrderTransactionFailures(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			order := mtcLifecycleTestOrder(t, db)
			binding, lifecycle := mtcLifecycleTestBinding()
			ctx := context.Background()
			db.db = &transactionBeforeCommitFailure{DB: store}
			if _, err := db.ReserveMTCLifecycleOrder(ctx, order.ID,
				"account", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(1), time.Now().Add(time.Minute)); err == nil {
				t.Fatal("failed transaction reported success")
			}
			unchanged, err := db.GetOrder(ctx, order.ID)
			if err != nil || unchanged.MTC != nil ||
				unchanged.MTCLifecycle != nil {
				t.Fatalf("failed transaction changed order: %v, %v",
					unchanged, err)
			}
			db.db = &transactionReportedAfterCommit{DB: store}
			if _, err := db.ReserveMTCLifecycleOrder(ctx, order.ID,
				"account", "provisioner", binding, lifecycle,
				mtcLifecycleTestJTI(1), time.Now().Add(time.Minute)); err != nil {
				t.Fatalf("post-commit state was not reconciled: %v", err)
			}
		})
	}
}
