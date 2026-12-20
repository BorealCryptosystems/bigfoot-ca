// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	badgerV1 "github.com/dgraph-io/badger"
	badgerV2 "github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type slhAfterWriteFailure struct{ nosql.DB }

func (store *slhAfterWriteFailure) Update(tx *database.Tx) error {
	operations := make([]*database.TxEntry, 0, len(tx.Operations)+1)
	for _, operation := range tx.Operations {
		operations = append(operations, operation)
		if operation.Cmd == database.Set {
			operations = append(operations, &database.TxEntry{
				Bucket: orderCoreV3Table,
				Key:    []byte("absent-rollback-check"),
				Value:  []byte("must-exist"),
				Cmd:    database.CmpOrRollback,
			})
			operations = append(operations, tx.Operations[len(operations)-1:]...)
			break
		}
	}
	return store.DB.Update(&database.Tx{Operations: operations})
}

type slhUpdateFailure struct {
	nosql.DB
	err error
}

func (store *slhUpdateFailure) Update(*database.Tx) error { return store.err }

func TestReserveSLHFinalizationRealStore(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "slh.db")
			store, err := nosql.New(driver, path)
			if err != nil {
				t.Fatal(err)
			}
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			seed := func(table []byte, key string, value any) {
				t.Helper()
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.db.Set(table, []byte(key), raw); err != nil {
					t.Fatal(err)
				}
			}
			seed(accountTable, "account", dbAccount{
				ID: "account", ProvisionerID: "provisioner",
				Status: acme.StatusValid,
			})
			nextAuthorization := 0
			newOrder := func() *acme.Order {
				t.Helper()
				nextAuthorization++
				authorizationID := "authz-" + strconv.Itoa(nextAuthorization)
				seed(authzTable, authorizationID, dbAuthz{
					ID: authorizationID, AccountID: "account",
					Identifier: acme.Identifier{Type: acme.DNS, Value: "example.test"},
					Status:     acme.StatusValid, ExpiresAt: time.Now().Add(time.Hour),
				})
				order := &acme.Order{
					AccountID: "account", ProvisionerID: "provisioner",
					Status:           acme.StatusReady,
					ExpiresAt:        time.Now().Add(time.Hour),
					Identifiers:      []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
					AuthorizationIDs: []string{authorizationID},
				}
				if err := db.CreateOrder(ctx, order); err != nil {
					t.Fatal(err)
				}
				return order
			}
			makeIntent := func(order *acme.Order, serial string) acme.SLHFinalizationIntent {
				csr := []byte("signed DER CSR for a separate parser test")
				now := time.Now().UTC().Truncate(time.Second)
				return acme.SLHFinalizationIntent{
					OrderID: order.ID, AccountID: "account",
					ProvisionerID: "provisioner", CSRDER: csr,
					CSRHash: sha256.Sum256(csr), Serial: serial,
					NotBefore: now.Add(-time.Minute),
					NotAfter:  now.Add(time.Hour),
				}
			}
			serial := new(big.Int).Lsh(big.NewInt(1), 158).String()
			order := newOrder()
			intent := makeIntent(order, serial)
			bad := intent
			bad.AccountID = "another"
			if _, err := db.ReserveSLHFinalization(ctx, bad); err == nil {
				t.Fatal("foreign account reserved order")
			}
			bad = intent
			bad.CSRHash = [32]byte{}
			if _, err := db.ReserveSLHFinalization(ctx, bad); err == nil {
				t.Fatal("invalid CSR hash reserved order")
			}
			bad = intent
			bad.Serial = "1"
			if _, err := db.ReserveSLHFinalization(ctx, bad); err == nil {
				t.Fatal("short serial reserved order")
			}
			bad = intent
			bad.CSRDER = bytes.Repeat([]byte{'x'}, maxSLHFinalizationCSRBytes+1)
			bad.CSRHash = sha256.Sum256(bad.CSRDER)
			if _, err := db.ReserveSLHFinalization(ctx, bad); err == nil {
				t.Fatal("oversize CSR reserved order")
			}
			db.slhFinalizationSupported = false
			if _, err := db.ReserveSLHFinalization(ctx, intent); err == nil {
				t.Fatal("unsupported store reserved order")
			}
			db.slhFinalizationSupported = true
			seed(accountTable, "account", dbAccount{
				ID: "account", ProvisionerID: "provisioner",
				Status: acme.StatusDeactivated,
			})
			if _, err := db.ReserveSLHFinalization(ctx, intent); err == nil {
				t.Fatal("deactivated account reserved order")
			}
			seed(accountTable, "account", dbAccount{
				ID: "account", ProvisionerID: "provisioner",
				Status: acme.StatusValid,
			})
			seed(authzTable, order.AuthorizationIDs[0], dbAuthz{
				ID: order.AuthorizationIDs[0], AccountID: "account",
				Status:    acme.StatusValid,
				ExpiresAt: time.Now().Add(-time.Minute),
			})
			if _, err := db.ReserveSLHFinalization(ctx, intent); err == nil {
				t.Fatal("expired authorization reserved order")
			}
			seed(authzTable, order.AuthorizationIDs[0], dbAuthz{
				ID: order.AuthorizationIDs[0], AccountID: "account",
				Status:    acme.StatusValid,
				ExpiresAt: time.Now().Add(time.Hour),
			})
			issuedSerial := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 158),
				big.NewInt(1)).String()
			seed(certBySerialTable, issuedSerial, dbSerial{
				Serial: issuedSerial, CertificateID: "existing",
			})
			issued := makeIntent(order, issuedSerial)
			if _, err := db.ReserveSLHFinalization(ctx, issued); err == nil {
				t.Fatal("issued serial reserved again")
			}
			stale, err := db.GetOrder(ctx, order.ID)
			if err != nil {
				t.Fatal(err)
			}
			originalStore := db.db
			db.db = &slhAfterWriteFailure{DB: originalStore}
			if _, err := db.ReserveSLHFinalization(ctx, intent); err == nil {
				t.Fatal("injected failure after a prepared write was not reported")
			}
			db.db = originalStore
			if _, err := db.GetSLHFinalizationIntent(ctx, order.ID); !nosql.IsErrNotFound(err) {
				t.Fatalf("failed transaction retained intent: %v", err)
			}
			if _, err := db.db.Get(slhFinalizationSerialTable, []byte(serial)); !nosql.IsErrNotFound(err) {
				t.Fatalf("failed transaction retained serial index: %v", err)
			}
			unreserved, err := db.GetOrder(ctx, order.ID)
			if err != nil || unreserved.Status != acme.StatusReady {
				t.Fatalf("failed transaction changed order: %v, %v", unreserved, err)
			}
			reserved, err := db.ReserveSLHFinalization(ctx, intent)
			if err != nil || reserved.Status != acme.StatusProcessing {
				t.Fatalf("reservation: order=%v err=%v", reserved, err)
			}
			stale.Status = acme.StatusInvalid
			if err := db.UpdateOrder(ctx, stale); err == nil {
				t.Fatal("stale order overwrote processing reservation")
			}
			if err := reserved.UpdateStatus(ctx, db); err != nil ||
				reserved.Status != acme.StatusProcessing {
				t.Fatalf("processing order became invalid: %v", err)
			}
			reserved.ExpiresAt = time.Now().Add(-time.Minute)
			if err := reserved.UpdateStatus(ctx, db); err != nil ||
				reserved.Status != acme.StatusProcessing {
				t.Fatalf("expired processing order became invalid: %v", err)
			}
			if _, err := db.ReserveSLHFinalization(ctx, intent); err == nil {
				t.Fatal("retry acquired another signing claim")
			}
			read, err := db.GetSLHFinalizationIntent(ctx, order.ID)
			if err != nil || read.CSRHash != intent.CSRHash ||
				!bytes.Equal(read.CSRDER, intent.CSRDER) {
				t.Fatalf("durable intent differs: %+v, %v", read, err)
			}
			read.CSRDER[0] ^= 1
			again, err := db.GetSLHFinalizationIntent(ctx, order.ID)
			if err != nil || !bytes.Equal(again.CSRDER, intent.CSRDER) {
				t.Fatal("read mutated durable CSR")
			}
			if err := db.CheckSLHFinalization(ctx, order.ID, "another",
				intent.CSRHash); err == nil {
				t.Fatal("foreign account matched the signing intent")
			}
			if err := db.CheckSLHFinalization(ctx, order.ID, intent.AccountID,
				sha256.Sum256([]byte("another CSR"))); err == nil {
				t.Fatal("different CSR matched the signing intent")
			}
			if err := db.db.Set(slhFinalizationSerialTable, []byte(serial),
				[]byte("another order")); err != nil {
				t.Fatal(err)
			}
			if err := db.CheckSLHFinalization(ctx, order.ID, intent.AccountID,
				intent.CSRHash); err == nil {
				t.Fatal("divergent serial index matched the signing intent")
			}
			if err := db.db.Set(slhFinalizationSerialTable, []byte(serial),
				[]byte(order.ID)); err != nil {
				t.Fatal(err)
			}
			record, err := db.db.Get(slhFinalizationTable, []byte(order.ID))
			if err != nil {
				t.Fatal(err)
			}
			unknown := append(bytes.Clone(bytes.TrimSuffix(record, []byte("}"))),
				[]byte(",\"unexpected\":true}")...)
			if err := db.db.Set(slhFinalizationTable, []byte(order.ID), unknown); err != nil {
				t.Fatal(err)
			}
			if _, err := db.GetSLHFinalizationIntent(ctx, order.ID); err == nil {
				t.Fatal("unknown record field accepted")
			}
			if err := db.db.Set(slhFinalizationTable, []byte(order.ID), record); err != nil {
				t.Fatal(err)
			}
			collision := makeIntent(newOrder(), serial)
			if _, err := db.ReserveSLHFinalization(ctx, collision); err == nil {
				t.Fatal("duplicate serial reserved")
			}
			current, err := db.GetOrder(ctx, collision.OrderID)
			if err != nil || current.Status != acme.StatusReady {
				t.Fatal("failed serial claim mutated order")
			}
			serialAt := func(offset int64) string {
				return new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 158),
					big.NewInt(offset)).String()
			}
			boundary := makeIntent(newOrder(), serialAt(2))
			boundary.CSRDER = bytes.Repeat([]byte{'x'}, maxSLHFinalizationCSRBytes)
			boundary.CSRHash = sha256.Sum256(boundary.CSRDER)
			if _, err := db.ReserveSLHFinalization(ctx, boundary); err != nil {
				t.Fatalf("CSR at exact limit was refused: %v", err)
			}
			reported := makeIntent(newOrder(), serialAt(3))
			db.db = &transactionReportedAfterCommit{DB: originalStore}
			if _, err := db.ReserveSLHFinalization(ctx, reported); !errors.Is(err, acme.ErrSLHReservationUncertain) {
				t.Fatalf("post-commit error was not marked uncertain: %v", err)
			}
			db.db = originalStore
			if err := db.CheckSLHFinalization(ctx, reported.OrderID,
				reported.AccountID, reported.CSRHash); err != nil {
				t.Fatalf("committed intent lost after reported error: %v", err)
			}
			conflict := makeIntent(newOrder(), serialAt(4))
			var conflictErr error
			switch driver {
			case "badgerv1":
				conflictErr = badgerV1.ErrConflict
			case "badgerv2":
				conflictErr = badgerV2.ErrConflict
			}
			if conflictErr != nil {
				db.db = &slhUpdateFailure{DB: originalStore, err: conflictErr}
				if _, err := db.ReserveSLHFinalization(ctx, conflict); err == nil || errors.Is(err, acme.ErrSLHReservationUncertain) {
					t.Fatalf("certain conflict was not rejected: %v", err)
				}
				db.db = originalStore
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := nosql.New(driver, path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			db, err = New(reopened)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.GetSLHFinalizationIntent(ctx, order.ID); err != nil {
				t.Fatalf("reservation lost after reopen: %v", err)
			}
			if _, err := db.ReserveSLHFinalization(ctx, collision); err == nil {
				t.Fatal("serial collision lost after reopen")
			}
		})
	}
}

func TestReserveSLHFinalizationConcurrent(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "slh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	db, err := newMigratedACMEStore(t, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	identifier := acme.Identifier{Type: acme.DNS, Value: "example.test"}
	for table, entries := range map[string]map[string]any{
		string(accountTable): {"a": dbAccount{ID: "a", ProvisionerID: "p", Status: acme.StatusValid}},
		string(authzTable): {"z": dbAuthz{
			ID:         "z",
			AccountID:  "a",
			Identifier: identifier,
			Status:     acme.StatusValid,
			ExpiresAt:  time.Now().Add(time.Hour),
		}},
	} {
		for key, value := range entries {
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.db.Set([]byte(table), []byte(key), raw); err != nil {
				t.Fatal(err)
			}
		}
	}
	order := &acme.Order{
		AccountID: "a", ProvisionerID: "p", Status: acme.StatusReady,
		ExpiresAt: time.Now().Add(time.Hour), AuthorizationIDs: []string{"z"},
		Identifiers: []acme.Identifier{identifier},
	}
	if err := db.CreateOrder(ctx, order); err != nil {
		t.Fatal(err)
	}
	csr := []byte("CSR")
	now := time.Now().UTC().Truncate(time.Second)
	intent := acme.SLHFinalizationIntent{
		OrderID: order.ID, AccountID: "a", ProvisionerID: "p",
		CSRDER: csr, CSRHash: sha256.Sum256(csr),
		Serial:    new(big.Int).Lsh(big.NewInt(1), 158).String(),
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(time.Hour),
	}
	var wait sync.WaitGroup
	results := make(chan error, 16)
	for range 16 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := db.ReserveSLHFinalization(ctx, intent)
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("%d signing claims, want exactly one", success)
	}
}

func TestCheckSLHFinalizationUnsupportedStore(t *testing.T) {
	store := &DB{sqlShared: true}
	if err := store.CheckSLHFinalization(context.Background(),
		"order", "account", [32]byte{}); err != acme.ErrNotFound {
		t.Fatalf("SQL processing cannot fall back to its own intent: %v", err)
	}
}
