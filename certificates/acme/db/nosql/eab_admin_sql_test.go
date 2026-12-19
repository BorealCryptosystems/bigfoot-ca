// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

func TestExternalAccountKeyAPIAtomicOnBbolt(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	first, err := db.CreateExternalAccountKey(ctx, "provisioner", "reference")
	if err != nil || first == nil || first.ID == "" || len(first.HmacKey) != 32 {
		t.Fatalf("create EAB key: %v", err)
	}
	if _, err := db.CreateExternalAccountKey(ctx, "provisioner", "reference"); !errors.Is(err, acme.ErrEABReferenceExists) {
		t.Fatalf("duplicate reference was accepted: %v", err)
	}
	if err := db.DeleteExternalAccountKey(ctx, "other", first.ID); err == nil {
		t.Fatal("wrong provisioner deleted EAB key")
	}
	key, err := db.GetExternalAccountKeyByReference(ctx, "provisioner", "reference")
	if err != nil || key.ID != first.ID {
		t.Fatalf("reference index differs from key: %v", err)
	}
	page, cursor, err := db.GetExternalAccountKeys(ctx, "provisioner", "", 10)
	if err != nil || len(page) != 1 || page[0].ID != first.ID || cursor != "" {
		t.Fatalf("provisioner index differs from key: %v, %q", err, cursor)
	}
	if err := db.DeleteExternalAccountKey(ctx, "provisioner", first.ID); err != nil {
		t.Fatalf("delete EAB key: %v", err)
	}
	if _, err := db.GetExternalAccountKeyByReference(ctx, "provisioner", "reference"); !acme.IsErrNotFound(err) {
		t.Fatalf("deleted reference remains visible: %v", err)
	}
	page, cursor, err = db.GetExternalAccountKeys(ctx, "provisioner", "", 10)
	if err != nil || len(page) != 0 || cursor != "" {
		t.Fatalf("deleted key remains indexed: %v, %q", err, cursor)
	}
	if _, err := db.CreateExternalAccountKey(ctx, "provisioner", "reference"); err != nil {
		t.Fatalf("deleted reference cannot be reused: %v", err)
	}
}

func TestEABReferenceEncodingAndLegacyLookupOnBbolt(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	legacy, err := db.CreateExternalAccountKey(ctx, "acme/tenant.a", "b")
	if err != nil {
		t.Fatal(err)
	}
	modernKey := []byte(referenceKey(legacy.ProvisionerID, legacy.Reference))
	legacyWire, err := db.db.Get(externalAccountKeyIDsByReferenceTable, modernKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(externalAccountKeyIDsByReferenceTable,
		[]byte(legacyReferenceKey(legacy.ProvisionerID, legacy.Reference)), legacyWire); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Del(externalAccountKeyIDsByReferenceTable, modernKey); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateExternalAccountKey(ctx, legacy.ProvisionerID,
		legacy.Reference); !errors.Is(err, acme.ErrEABReferenceExists) {
		t.Fatalf("legacy duplicate accepted: %v", err)
	}
	modern, err := db.CreateExternalAccountKey(ctx, "acme/tenant", "a.b")
	if err != nil {
		t.Fatalf("distinct reference pair collided with legacy index: %v", err)
	}
	for _, key := range []*acme.ExternalAccountKey{legacy, modern} {
		got, err := db.GetExternalAccountKeyByReference(ctx,
			key.ProvisionerID, key.Reference)
		if err != nil || got.ID != key.ID {
			t.Fatalf("reference lookup differs for %q: %v", key.ProvisionerID, err)
		}
	}
	if err := db.DeleteExternalAccountKey(ctx, legacy.ProvisionerID,
		legacy.ID); err != nil {
		t.Fatalf("legacy reference could not be deleted: %v", err)
	}
	got, err := db.GetExternalAccountKeyByReference(ctx,
		modern.ProvisionerID, modern.Reference)
	if err != nil || got.ID != modern.ID {
		t.Fatalf("modern key lost after legacy deletion: %v", err)
	}
}

func TestExternalAccountKeyAPIDeletionRollbackOnBbolt(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	key, err := db.CreateExternalAccountKey(ctx, "provisioner", "reference")
	if err != nil {
		t.Fatal(err)
	}
	reference := []byte(referenceKey("provisioner", "reference"))
	if err := db.db.Set(externalAccountKeyIDsByReferenceTable, reference,
		[]byte(`{"reference":"reference","externalAccountKeyID":"other"}`)); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteExternalAccountKey(ctx, "provisioner", key.ID); err == nil {
		t.Fatal("corrupt reference index allowed deletion")
	}
	if _, err := db.GetExternalAccountKey(ctx, "provisioner", key.ID); err != nil {
		t.Fatalf("failed deletion removed key: %v", err)
	}
	page, _, err := db.GetExternalAccountKeys(ctx, "provisioner", "", 10)
	if err != nil || len(page) != 1 || page[0].ID != key.ID {
		t.Fatalf("failed deletion removed provisioner index: %v", err)
	}
}

func TestAtomicEABAdministrationOnTransactionStore(t *testing.T) {
	db := newEABAccountTestDB(t)
	ctx := context.Background()
	first := &dbExternalAccountKey{
		ID: "key-one", ProvisionerID: "provisioner", Reference: "reference",
		HmacKey: []byte("temporary-secret"), CreatedAt: time.Now().UTC(),
	}
	if err := db.createSQLExternalAccountKey(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := *first
	second.ID = "key-two"
	if err := db.createSQLExternalAccountKey(ctx, &second); err == nil {
		t.Fatal("duplicate reference was accepted")
	}
	if _, err := db.db.Get(externalAccountKeyTable,
		[]byte(second.ID)); !nosql.IsErrNotFound(err) {
		t.Fatalf("failed creation left a key row: %v", err)
	}
	key, err := db.GetExternalAccountKeyByReference(ctx,
		"provisioner", "reference")
	if err != nil || key.ID != first.ID {
		t.Fatalf("reference index differs from key: %v", err)
	}
	if err := db.deleteSQLExternalAccountKey(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetExternalAccountKey(ctx,
		"provisioner", first.ID); !nosql.IsErrNotFound(err) && err != acme.ErrNotFound {
		t.Fatalf("deleted key remained visible: %v", err)
	}
	if err := db.createSQLExternalAccountKey(ctx, &second); err != nil {
		t.Fatalf("reference cannot be reused after deletion: %v", err)
	}
}

func TestAtomicEABDeletionRejectsConflictingIndex(t *testing.T) {
	db := newEABAccountTestDB(t)
	ctx := context.Background()
	key := &dbExternalAccountKey{
		ID: "key-one", ProvisionerID: "provisioner", Reference: "reference",
		HmacKey: []byte("temporary-secret"), CreatedAt: time.Now().UTC(),
	}
	if err := db.createSQLExternalAccountKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(externalAccountKeyIDsByReferenceTable,
		[]byte(referenceKey(key.ProvisionerID, key.Reference)),
		[]byte(`{"reference":"reference","externalAccountKeyID":"other"}`)); err != nil {
		t.Fatal(err)
	}
	if err := db.deleteSQLExternalAccountKey(ctx, key); err == nil {
		t.Fatal("conflicting reference index was accepted")
	}
	if _, err := db.db.Get(externalAccountKeyTable, []byte(key.ID)); err != nil {
		t.Fatalf("failed deletion removed the key: %v", err)
	}
}

func TestAtomicEABCreationRejectsOversizedReferenceKey(t *testing.T) {
	db := newEABAccountTestDB(t)
	key := &dbExternalAccountKey{
		ID: "key-one", ProvisionerID: "provisioner",
		Reference: strings.Repeat("r", 255),
		HmacKey:   []byte("temporary-secret"), CreatedAt: time.Now().UTC(),
	}
	if err := db.createSQLExternalAccountKey(context.Background(), key); err == nil {
		t.Fatal("oversized SQL reference key was accepted")
	}
	if _, err := db.db.Get(externalAccountKeyTable,
		[]byte(key.ID)); !nosql.IsErrNotFound(err) {
		t.Fatalf("oversized reference left an EAB row: %v", err)
	}
}

func TestAtomicEABCreationRefusesBlobCapacityBeforeMutation(t *testing.T) {
	db := newEABAccountTestDB(t)
	var ids []string
	for index := 0; ; index++ {
		id := fmt.Sprintf("%03d%s", index, strings.Repeat("x", 252))
		candidate, err := json.Marshal(append(ids, id))
		if err != nil {
			t.Fatal(err)
		}
		if len(candidate) > maxEABProvisionerIndexBytes {
			break
		}
		ids = append(ids, id)
	}
	previous, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(previous) > maxEABProvisionerIndexBytes ||
		len(previous)+258 <= maxEABProvisionerIndexBytes {
		t.Fatalf("fixture is not near the BLOB capacity: %d", len(previous))
	}
	if err := db.db.Set(externalAccountKeyIDsByProvisionerIDTable,
		[]byte("provisioner"), previous); err != nil {
		t.Fatal(err)
	}
	key := &dbExternalAccountKey{
		ID:            fmt.Sprintf("%03d%s", len(ids), strings.Repeat("x", 252)),
		ProvisionerID: "provisioner",
		HmacKey:       []byte("temporary-secret"), CreatedAt: time.Now().UTC(),
	}
	if err := db.createSQLExternalAccountKey(context.Background(), key); err == nil {
		t.Fatal("EAB creation accepted an index beyond BLOB capacity")
	}
	if _, err := db.db.Get(externalAccountKeyTable,
		[]byte(key.ID)); !nosql.IsErrNotFound(err) {
		t.Fatalf("capacity refusal left an EAB key: %v", err)
	}
	actual, err := db.db.Get(externalAccountKeyIDsByProvisionerIDTable,
		[]byte("provisioner"))
	if err != nil || string(actual) != string(previous) {
		t.Fatalf("capacity refusal changed the index: %v", err)
	}
}

func TestLegacyLargeEABIndexCanShrinkWithoutNewCreation(t *testing.T) {
	db := newEABAccountTestDB(t)
	ids := make([]string, 257)
	for index := range ids {
		ids[index] = fmt.Sprintf("%03d%s", index, strings.Repeat("x", 252))
	}
	previous, err := json.Marshal(ids)
	if err != nil || len(previous) <= maxEABProvisionerIndexBytes ||
		len(previous) > maxLegacyEABProvisionerIndexReadBytes {
		t.Fatalf("invalid legacy index fixture: %d, %v", len(previous), err)
	}
	if err := db.db.Set(externalAccountKeyIDsByProvisionerIDTable,
		[]byte("provisioner"), previous); err != nil {
		t.Fatal(err)
	}
	key := &dbExternalAccountKey{
		ID: ids[0], ProvisionerID: "provisioner",
		HmacKey: []byte("temporary-secret"), CreatedAt: time.Now().UTC(),
	}
	encoded, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(externalAccountKeyTable, []byte(key.ID), encoded); err != nil {
		t.Fatal(err)
	}
	if err := db.deleteSQLExternalAccountKey(context.Background(), key); err != nil {
		t.Fatalf("legacy large index cannot shrink: %v", err)
	}
	current, err := db.db.Get(externalAccountKeyIDsByProvisionerIDTable,
		[]byte("provisioner"))
	if err != nil || len(current) >= len(previous) {
		t.Fatalf("legacy index did not shrink: %d, %v", len(current), err)
	}
}

func TestSQLEABListUsesBoundedCursor(t *testing.T) {
	db := newEABAccountTestDB(t)
	ctx := context.Background()
	for _, id := range []string{"key-c", "key-a", "key-b"} {
		if err := db.createSQLExternalAccountKey(ctx, &dbExternalAccountKey{
			ID: id, ProvisionerID: "provisioner",
			HmacKey: []byte("temporary-secret"), CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	db.sqlShared = true
	page, next, err := db.GetExternalAccountKeys(ctx, "provisioner", "", 2)
	if err != nil || len(page) != 2 || page[0].ID != "key-a" ||
		page[1].ID != "key-b" || next != "key-b" {
		t.Fatalf("first EAB page differs: %v %q", err, next)
	}
	page, next, err = db.GetExternalAccountKeys(ctx,
		"provisioner", next, 2)
	if err != nil || len(page) != 1 || page[0].ID != "key-c" || next != "" {
		t.Fatalf("second EAB page differs: %v %q", err, next)
	}
	if _, _, err := db.GetExternalAccountKeys(ctx,
		"provisioner", "", 101); err == nil {
		t.Fatal("unbounded EAB page size was accepted")
	}
}

func TestEABListRejectsMissingIndexedKey(t *testing.T) {
	db := newEABAccountTestDB(t)
	ctx := context.Background()
	key, err := db.CreateExternalAccountKey(ctx, "provisioner", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Del(externalAccountKeyTable, []byte(key.ID)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.GetExternalAccountKeys(ctx,
		"provisioner", "", 10); err == nil {
		t.Fatal("dangling EAB provisioner index was accepted")
	}
}

func TestAtomicEABAdministrationConcurrentProvisionerIndex(t *testing.T) {
	db := newEABAccountTestDB(t)
	other, err := New(db.db)
	if err != nil {
		t.Fatal(err)
	}
	clients := []*DB{db, other}
	var results [2]error
	var group sync.WaitGroup
	for i := range clients {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			key := &dbExternalAccountKey{
				ID:            "key-" + string(rune('a'+index)),
				ProvisionerID: "provisioner",
				Reference:     "reference-" + string(rune('a'+index)),
				HmacKey:       []byte("temporary-secret"), CreatedAt: time.Now().UTC(),
			}
			results[index] = clients[index].createSQLExternalAccountKey(
				context.Background(), key)
		}(i)
	}
	group.Wait()
	for _, err := range results {
		if err != nil {
			t.Fatalf("concurrent distinct EAB key creation failed: %v", results)
		}
	}
	db.sqlShared = true
	page, next, err := db.GetExternalAccountKeys(context.Background(),
		"provisioner", "", 2)
	if err != nil || len(page) != 2 || next != "" {
		t.Fatalf("concurrent EAB index is incomplete: %v %q", err, next)
	}
}

func TestAtomicEABAdministrationConcurrentDuplicateReference(t *testing.T) {
	db := newEABAccountTestDB(t)
	other, err := New(db.db)
	if err != nil {
		t.Fatal(err)
	}
	clients := []*DB{db, other}
	var results [2]error
	var group sync.WaitGroup
	for i := range clients {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			results[index] = clients[index].createSQLExternalAccountKey(
				context.Background(), &dbExternalAccountKey{
					ID:            "key-" + string(rune('a'+index)),
					ProvisionerID: "provisioner",
					Reference:     "same-reference",
					HmacKey:       []byte("temporary-secret"),
					CreatedAt:     time.Now().UTC(),
				})
		}(i)
	}
	group.Wait()
	accepted, duplicate := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, acme.ErrEABReferenceExists):
			duplicate++
		default:
			t.Fatalf("unexpected concurrent creation result: %v", err)
		}
	}
	if accepted != 1 || duplicate != 1 {
		t.Fatalf("concurrent reference results: accepted=%d duplicate=%d", accepted, duplicate)
	}
	page, cursor, err := db.GetExternalAccountKeys(context.Background(),
		"provisioner", "", 10)
	if err != nil || len(page) != 1 || cursor != "" {
		t.Fatalf("failed creation left an indexed key: %v, %q", err, cursor)
	}
	for _, id := range []string{"key-a", "key-b"} {
		_, err := db.db.Get(externalAccountKeyTable, []byte(id))
		if id == page[0].ID && err != nil ||
			id != page[0].ID && !nosql.IsErrNotFound(err) {
			t.Fatalf("key row differs from index for %q: %v", id, err)
		}
	}
}
