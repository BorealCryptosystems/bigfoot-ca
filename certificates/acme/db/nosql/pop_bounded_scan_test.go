// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	nosqlDB "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type popPageOnlyStore struct {
	nosqlDB.DB
	pageCalls      int
	forbidTraceGet bool
	forbidPointGet bool
}

type popWithoutBoundedGet struct{ nosqlDB.DB }

func (store *popPageOnlyStore) Get(bucket, key []byte) ([]byte, error) {
	if store.forbidPointGet {
		panic("PoP bootstrap must use bounded point reads")
	}
	if store.forbidTraceGet && bytes.Equal(bucket, popTraceTable) {
		panic("PoP scan must decode bounded page values without Get")
	}
	return store.DB.Get(bucket, key)
}

func (store *popPageOnlyStore) GetBounded(bucket, key []byte,
	maxValueBytes int,
) ([]byte, error) {
	return store.DB.(boundedPointGetter).GetBounded(bucket, key,
		maxValueBytes)
}

func (store *popPageOnlyStore) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return store.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

func (store *popPageOnlyStore) List([]byte) ([]*database.Entry, error) {
	panic("PoP scan must not use unbounded List")
}

func (store *popPageOnlyStore) ListPage(bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	store.pageCalls++
	return store.DB.(boundedStorePager).ListPage(bucket, after,
		limit, maxValueBytes)
}

func TestPoPBootstrapUsesBoundedPageOnExistingState(t *testing.T) {
	db := newEABAccountTestDB(t)
	if err := db.db.Set(popActiveTable, []byte("0"), []byte("occupied")); err != nil {
		t.Fatal(err)
	}
	store := &popPageOnlyStore{DB: db.db}
	db.db = store
	if err := db.ConfigurePoP(1, 1, 32<<10); err == nil {
		t.Fatal("missing metadata accepted existing PoP state")
	}
	if store.pageCalls != 1 {
		t.Fatalf("bootstrap used %d pages, want one", store.pageCalls)
	}
}

func TestPoPSQLBootstrapUsesBoundedPageOnOrphanTrace(t *testing.T) {
	db := newEABAccountTestDB(t)
	if err := db.db.Set(popTraceTable, []byte("orphan"), []byte("occupied")); err != nil {
		t.Fatal(err)
	}
	store := &popPageOnlyStore{DB: db.db}
	db.db = store
	db.sqlShared = true
	db.popSQLConflictRetries = 1
	if err := db.ConfigurePoP(1, 1, 32<<10); err == nil {
		t.Fatal("orphan SQL trace was accepted")
	}
	if store.pageCalls < 2 || store.pageCalls > 4 {
		t.Fatalf("SQL bootstrap used %d pages, want two to four bounded pages", store.pageCalls)
	}
}

func TestPoPIncidentCountStopsAtCapacity(t *testing.T) {
	db := newEABAccountTestDB(t)
	for index := 0; index < 100; index++ {
		id := fmt.Sprintf("order-%03d", index)
		wire, err := json.Marshal(popTrace{
			Request:  testPoPRequest(),
			Decision: testPoPDecision(),
			Version:  3, Phase: popTraceIncident, Engaged: true, OrderID: id,
			AccountID: "account", ProvisionerID: "provisioner",
			FinalizerID: "finalizer", UpdatedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.db.Set(popTraceTable, []byte(id), wire); err != nil {
			t.Fatal(err)
		}
	}
	store := &popPageOnlyStore{DB: db.db, forbidTraceGet: true}
	db.db = store
	if _, _, err := db.countPoPIncidents(map[string]bool{}, 1); err == nil {
		t.Fatal("incident count beyond capacity was accepted")
	}
	if store.pageCalls != 1 {
		t.Fatalf("incident scan used %d pages, want one", store.pageCalls)
	}
}

func TestPoPIncidentCountUsesBoundedPageValue(t *testing.T) {
	db := newEABAccountTestDB(t)
	trace, err := json.Marshal(popTrace{
		Request:  testPoPRequest(),
		Decision: testPoPDecision(),
		Version:  3,
		Phase:    popTraceIncident, Engaged: true,
		OrderID:       "incident-order",
		AccountID:     "account",
		ProvisionerID: "provisioner",
		FinalizerID:   "finalizer",
		UpdatedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(popTraceTable, []byte("incident-order"), trace); err != nil {
		t.Fatal(err)
	}
	store := &popPageOnlyStore{DB: db.db, forbidTraceGet: true}
	db.db = store
	count, perAccount, err := db.countPoPIncidents(map[string]bool{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || perAccount["account"] != 1 || store.pageCalls != 1 {
		t.Fatalf("bounded incident scan: count=%d byAccount=%v pages=%d",
			count, perAccount, store.pageCalls)
	}
	index, err := db.buildPoPCapacityIndex(2, 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	if !index.Members["incident-order"].Incident || store.pageCalls != 2 {
		t.Fatalf("bounded index rebuild: member=%v pages=%d",
			index.Members["incident-order"], store.pageCalls)
	}
}

func TestPoPIncidentCountRejectsOversizedPageValue(t *testing.T) {
	db := newEABAccountTestDB(t)
	if err := db.db.Set(popTraceTable, []byte("oversized"),
		bytes.Repeat([]byte("x"), maxPoPTraceBytes+1)); err != nil {
		t.Fatal(err)
	}
	store := &popPageOnlyStore{DB: db.db, forbidTraceGet: true}
	db.db = store
	if _, _, err := db.countPoPIncidents(map[string]bool{}, 2); err == nil {
		t.Fatal("oversized PoP trace was accepted")
	}
	if store.pageCalls != 1 {
		t.Fatalf("oversized trace scan used %d pages, want one", store.pageCalls)
	}
	if _, err := db.buildPoPCapacityIndex(2, 32<<10); err == nil {
		t.Fatal("oversized PoP trace was accepted by index rebuild")
	}
	if store.pageCalls != 2 {
		t.Fatalf("oversized index scan used %d pages, want two", store.pageCalls)
	}
}

func TestPoPBootstrapRequiresBoundedPointRead(t *testing.T) {
	db := newEABAccountTestDB(t)
	db.db = &popWithoutBoundedGet{DB: db.db}
	if err := db.ConfigurePoP(1, 1, 32<<10); err == nil {
		t.Fatal("PoP accepted a store without bounded point reads")
	}
}

func TestPoPBootstrapDoesNotUseUnboundedPointRead(t *testing.T) {
	db := newEABAccountTestDB(t)
	db.db = &popPageOnlyStore{DB: db.db, forbidPointGet: true}
	if err := db.ConfigurePoP(1, 1, 32<<10); err != nil {
		t.Fatal(err)
	}
}

func TestPoPBootstrapRejectsOversizedActiveSlotBeforeDecode(t *testing.T) {
	db := newEABAccountTestDB(t)
	if err := db.db.Set(popMetadataTable, []byte("slotCapacity"), []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(popActiveTable, popSlotKey(0),
		bytes.Repeat([]byte("x"), 513)); err != nil {
		t.Fatal(err)
	}
	if err := db.ConfigurePoP(1, 1, 32<<10); err == nil {
		t.Fatal("oversized active slot accepted")
	}
	if _, err := db.db.Get(popMetadataTable, []byte("generation")); !nosqlDB.IsErrNotFound(err) {
		t.Fatalf("failed bootstrap changed generation: %v", err)
	}
}

func TestPoPBootstrapRejectsOversizedActiveOrderBeforeDecode(t *testing.T) {
	db := newEABAccountTestDB(t)
	if err := db.db.Set(popMetadataTable, []byte("slotCapacity"), []byte("1")); err != nil {
		t.Fatal(err)
	}
	ref, err := json.Marshal(popActiveRef{Version: 1, OrderID: "order"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(popActiveTable, popSlotKey(0), ref); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(orderCoreV3Table, []byte("order"),
		bytes.Repeat([]byte("x"), (32<<10)+1)); err != nil {
		t.Fatal(err)
	}
	if err := db.ConfigurePoP(1, 1, 32<<10); err == nil {
		t.Fatal("oversized active order accepted")
	}
}

func TestPoPGenerationRejectsOversizedValueBeforeDecode(t *testing.T) {
	db := newEABAccountTestDB(t)
	if err := db.db.Set(popMetadataTable, []byte("generation"),
		bytes.Repeat([]byte("1"), 21)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.readPoPGeneration(); err == nil {
		t.Fatal("oversized generation accepted")
	}
}

func TestPoPCapacityIndexRejectsOversizedValueBeforeDecode(t *testing.T) {
	db := newEABAccountTestDB(t)
	db.popCapacity = 1
	limit := popCapacityIndexByteLimit(db.popCapacity)
	if err := db.db.Set(popMetadataTable, []byte(popIndexKey),
		bytes.Repeat([]byte("x"), limit+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.readPoPCapacityIndex(); err == nil {
		t.Fatal("oversized capacity index accepted")
	}
}
