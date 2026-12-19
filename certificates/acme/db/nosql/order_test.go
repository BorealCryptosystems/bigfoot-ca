// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

func testV3Order(t *testing.T, store *DB, id string) *dbOrder {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	order := &dbOrder{
		ID:            id,
		AccountID:     "account",
		ProvisionerID: "acme/test",
		Status:        acme.StatusPending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		Identifiers: []acme.Identifier{
			{Type: acme.DNS, Value: "example.test"},
		},
	}
	putIndexedOrder(t, store, order)
	return order
}

func TestDB_getDBOrder(t *testing.T) {
	t.Run("absent core", func(t *testing.T) {
		store := newAccountOrderIndexTestDB(t)
		if _, err := store.getDBOrder(context.Background(), "missing"); !errors.Is(err, database.ErrNotFound) {
			t.Fatalf("absent order core: %v", err)
		}
	})
	t.Run("corrupt core", func(t *testing.T) {
		store := newAccountOrderIndexTestDB(t)
		order := testV3Order(t, store, "corrupt-order")
		if err := store.db.Set(orderCoreV3Table, []byte(order.ID),
			[]byte("{}")); err != nil {
			t.Fatal(err)
		}
		if _, err := store.getDBOrder(context.Background(), order.ID); err == nil {
			t.Fatal("corrupt order core was accepted")
		}
	})
	t.Run("valid core state and index", func(t *testing.T) {
		store := newAccountOrderIndexTestDB(t)
		want := testV3Order(t, store, "valid-order")
		got, err := store.getDBOrder(context.Background(), want.ID)
		if err != nil || got.ID != want.ID ||
			got.AccountID != want.AccountID ||
			got.ProvisionerID != want.ProvisionerID ||
			got.Status != want.Status ||
			!got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Fatalf("v3 order read: %+v, %v", got, err)
		}
	})
}

func TestDB_GetOrder(t *testing.T) {
	store := newAccountOrderIndexTestDB(t)
	want := testV3Order(t, store, "public-order")
	got, err := store.GetOrder(context.Background(), want.ID)
	if err != nil || got.ID != want.ID ||
		got.AccountID != want.AccountID ||
		got.ProvisionerID != want.ProvisionerID ||
		got.Status != acme.StatusPending ||
		len(got.Identifiers) != 1 ||
		got.Identifiers[0] != want.Identifiers[0] {
		t.Fatalf("public v3 order: %+v, %v", got, err)
	}
}

func TestDB_UpdateOrder(t *testing.T) {
	ctx := context.Background()
	store := newAccountOrderIndexTestDB(t)
	want := &acme.Order{
		AccountID: "account", ProvisionerID: "acme/test",
		Status: acme.StatusPending, ExpiresAt: time.Now().Add(time.Hour),
		Identifiers: []acme.Identifier{
			{Type: acme.DNS, Value: "example.test"},
		},
	}
	if err := store.CreateOrder(ctx, want); err != nil {
		t.Fatal(err)
	}
	order, err := store.GetOrder(ctx, want.ID)
	if err != nil {
		t.Fatal(err)
	}
	order.Status = acme.StatusValid
	order.CertificateID = "unregistered-certificate"
	if err := store.UpdateOrder(ctx, order); err == nil {
		t.Fatal("classic order bypassed its atomic finalization")
	}
	before, err := store.GetOrder(ctx, want.ID)
	if err != nil || before.Status != acme.StatusPending ||
		before.CertificateID != "" {
		t.Fatalf("rejected transition changed order: %+v, %v", before, err)
	}
	before.Status = acme.StatusInvalid
	if err := store.UpdateOrder(ctx, before); err != nil {
		t.Fatalf("pending to invalid transition: %v", err)
	}
	after, err := store.GetOrder(ctx, want.ID)
	if err != nil || after.Status != acme.StatusInvalid ||
		after.CertificateID != "" {
		t.Fatalf("v3 order update: %+v, %v", after, err)
	}
}
