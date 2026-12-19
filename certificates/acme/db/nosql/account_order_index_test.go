// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

func TestCreateOrderPublishesIndexesAtomically(t *testing.T) {
	db := newAccountOrderIndexTestDB(t)
	ctx := context.Background()
	first := &acme.Order{
		AccountID: "account", ProvisionerID: "acme/test",
		Status: acme.StatusPending, ExpiresAt: time.Now().Add(time.Hour),
		AuthorizationIDs: []string{"shared-authz"},
	}
	if err := db.CreateOrder(ctx, first); err != nil {
		t.Fatal(err)
	}
	ids, next, err := db.GetAccountOrderPage(ctx, "account", nil, 16)
	if err != nil || len(ids) != 1 || ids[0] != first.ID || len(next) != 0 {
		t.Fatalf("account page = %v, %x, %v", ids, next, err)
	}
	second := &acme.Order{
		AccountID: "account", ProvisionerID: "acme/test",
		Status: acme.StatusPending, ExpiresAt: time.Now().Add(time.Hour),
		AuthorizationIDs: []string{"shared-authz"},
	}
	if err := db.CreateOrder(ctx, second); err == nil {
		t.Fatal("duplicate authorization was accepted")
	}
	if _, err := db.db.Get(orderTable, []byte(second.ID)); !nosql.IsErrNotFound(err) {
		t.Fatalf("failed order was persisted: %v", err)
	}
}

func newAccountOrderIndexTestDB(t *testing.T) *DB {
	t.Helper()
	store, err := nosql.New(nosql.BBoltDriver, filepath.Join(t.TempDir(), "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	db, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(accountOrderPageMetaTable,
		accountOrderPageCompleteKey, accountOrderPageCompleteValue); err != nil {
		t.Fatal(err)
	}
	return db
}

func newMigratedACMEStore(t testing.TB, store nosql.DB) (*DB, error) {
	t.Helper()
	db, err := New(store)
	if err != nil {
		return nil, err
	}
	if err := store.Set(accountOrderPageMetaTable,
		accountOrderPageCompleteKey, accountOrderPageCompleteValue); err != nil {
		return nil, err
	}
	return db, nil
}

func putIndexedOrder(t *testing.T, db *DB, order *dbOrder) {
	t.Helper()
	wire, err := json.Marshal(order)
	if err != nil {
		t.Fatal(err)
	}
	key, err := accountOrderIndexKey(order)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(orderTable, []byte(order.ID), wire); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(accountOrderPageTable, key, accountOrderIndexValue); err != nil {
		t.Fatal(err)
	}
}

func TestAccountOrderPageBoundsAndStates(t *testing.T) {
	db := newAccountOrderIndexTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	for _, order := range []*dbOrder{
		{ID: "old-pending", AccountID: "account", ProvisionerID: "acme/test",
			CreatedAt: now.Add(-3 * time.Minute), ExpiresAt: now.Add(time.Hour),
			Status: acme.StatusPending},
		{ID: "new-valid", AccountID: "account", ProvisionerID: "acme/test",
			CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
			Status: acme.StatusValid},
		{ID: "other-pending", AccountID: "otherxx", ProvisionerID: "acme/test",
			CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			Status: acme.StatusPending},
	} {
		putIndexedOrder(t, db, order)
	}
	first, next, err := db.GetAccountOrderPage(context.Background(), "account", nil, 1)
	if err != nil || len(first) != 0 || len(next) == 0 {
		t.Fatalf("first page = %v, %x, %v", first, next, err)
	}
	second, end, err := db.GetAccountOrderPage(context.Background(), "account", next, 1)
	if err != nil || len(second) != 1 || second[0] != "old-pending" || len(end) != 0 {
		t.Fatalf("second page = %v, %x, %v", second, end, err)
	}
	if _, _, err := db.GetAccountOrderPage(context.Background(), "account", nil, 17); err == nil {
		t.Fatal("oversized page was accepted")
	}
	if _, _, err := db.GetAccountOrderPage(context.Background(), "otherxx", next, 1); err == nil {
		t.Fatal("cross-account cursor was accepted")
	}
	if err := db.db.Del(accountOrderPageMetaTable, accountOrderPageCompleteKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.GetAccountOrderPage(context.Background(), "account", nil, 1); err == nil {
		t.Fatal("unmigrated index was accepted")
	}
}

func TestAccountOrderPageReadsPreviouslyAcceptedLargePoPOrder(t *testing.T) {
	db := newAccountOrderIndexTestDB(t)
	now := time.Now().UTC()
	order := &dbOrder{
		ID: "large-pop", AccountID: "account", ProvisionerID: "acme/test",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Status: acme.StatusPending,
		Identifiers: []acme.Identifier{{Type: acme.DNS,
			Value: strings.Repeat("a", (1<<20)+1)}},
	}
	putIndexedOrder(t, db, order)
	ids, _, err := db.GetAccountOrderPage(context.Background(), "account", nil, 16)
	if err != nil || len(ids) != 1 || ids[0] != order.ID {
		t.Fatalf("large accepted order cannot be listed: %v, %v", ids, err)
	}
}

func TestResolveOrderByAuthorizationDoesNotSelectAnotherOrder(t *testing.T) {
	db := newAccountOrderIndexTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	for _, item := range []struct {
		orderID string
		authzID string
		chID    string
	}{
		{"first-order", "first-authz", "first-challenge"},
		{"second-order", "second-authz", "second-challenge"},
	} {
		order := &dbOrder{ID: item.orderID, AccountID: "account",
			ProvisionerID: "acme/test", Status: acme.StatusPending,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			AuthorizationIDs: []string{item.authzID}}
		putIndexedOrder(t, db, order)
		ref, err := json.Marshal(authorizationOrderRef{Version: 1,
			OrderID: order.ID, AccountID: order.AccountID,
			ProvisionerID: order.ProvisionerID})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.db.Set(authorizationOrderTable, []byte(item.authzID), ref); err != nil {
			t.Fatal(err)
		}
		authorization, err := json.Marshal(dbAuthz{ID: item.authzID,
			AccountID: "account", ChallengeIDs: []string{item.chID}})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.db.Set(authzTable, []byte(item.authzID), authorization); err != nil {
			t.Fatal(err)
		}
		challenge, err := json.Marshal(dbChallenge{ID: item.chID,
			AccountID: "account", Type: acme.WIREOIDC01})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.db.Set(challengeTable, []byte(item.chID), challenge); err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.ResolveOrderByAuthorization(context.Background(),
		"first-authz", "first-challenge", "account", "acme/test")
	if err != nil || got != "first-order" {
		t.Fatalf("first challenge resolved to %q, %v", got, err)
	}
	if _, err := db.ResolveOrderByAuthorization(context.Background(),
		"first-authz", "second-challenge", "account", "acme/test"); err == nil {
		t.Fatal("cross-order challenge was accepted")
	}
	if _, err := db.ResolveOrderByAuthorization(context.Background(),
		"first-authz", "first-challenge", "account", "acme/other"); err == nil {
		t.Fatal("cross-provisioner challenge was accepted")
	}
}
