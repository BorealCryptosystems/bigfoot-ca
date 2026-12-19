// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestCreateOrderPublishesIndexesAtomically(t *testing.T) {
	db := newAccountOrderIndexTestDB(t)
	ctx := context.Background()
	first := &acme.Order{
		AccountID: "account", ProvisionerID: "acme/test",
		Status: acme.StatusPending, ExpiresAt: time.Now().Add(time.Hour),
		Identifiers:      []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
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
		Identifiers:      []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
		AuthorizationIDs: []string{"shared-authz"},
	}
	if err := db.CreateOrder(ctx, second); err == nil {
		t.Fatal("duplicate authorization was accepted")
	}
	if _, err := db.db.Get(orderCoreV3Table, []byte(second.ID)); !nosql.IsErrNotFound(err) {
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
	db, err := newMigratedACMEStore(t, store)
	if err != nil {
		t.Fatal(err)
	}
	account, err := json.Marshal(dbAccount{
		ID: "account", ProvisionerID: "acme/test", Status: acme.StatusValid,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(accountTable, []byte("account"), account); err != nil {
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
	marker, err := store.Get(orderV3MetaTable, orderV3CompleteKey)
	if err == nil {
		if !bytes.Equal(marker, orderV3CompleteValue) {
			return nil, errors.New("invalid ACME order v3 test marker")
		}
		return db, nil
	}
	if !nosql.IsErrNotFound(err) {
		return nil, err
	}
	roleTable := []byte("test_acme_authority_role")
	if err := store.CreateTable(roleTable); err != nil {
		return nil, err
	}
	if err := db.InitializeEmptyOrdersV3(context.Background(),
		OrderV3Limits{}, roleTable, []byte("role"), []byte("test")); err != nil {
		return nil, err
	}
	return db, nil
}

func putIndexedOrder(t *testing.T, db *DB, order *dbOrder) {
	t.Helper()
	if len(order.Identifiers) == 0 {
		order.Identifiers = []acme.Identifier{{Type: acme.DNS, Value: "example.test"}}
	}
	var terminalAt, retainUntil *time.Time
	if order.Status == acme.StatusValid {
		order.CertificateID = "cert-" + order.ID
		terminal := order.CreatedAt.Add(time.Minute)
		retained := order.ExpiresAt.Add(defaultOrderV3Retention)
		terminalAt, retainUntil = &terminal, &retained
	}
	records, err := encodeOrderV3(order, 1, terminalAt, retainUntil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := accountOrderIndexKey(order)
	if err != nil {
		t.Fatal(err)
	}
	index, err := encodeOrderIndexV3(orderIndexV3FromRecords(
		orderV3Core(order), records.stateData))
	if err != nil {
		t.Fatal(err)
	}
	tx := new(database.Tx)
	tx.Set(orderCoreV3Table, []byte(order.ID), records.core)
	tx.Set(orderStateV3Table, []byte(order.ID), records.state)
	tx.Set(accountOrderPageV3Table, key, index)
	storedBytes := len(records.core) + len(records.state) + len(index) +
		2*len(order.ID) + len(key)
	for _, authorizationID := range order.AuthorizationIDs {
		tx.Set(authorizationOrderV3Table, []byte(authorizationID), []byte(order.ID))
		storedBytes += len(authorizationID) + len(order.ID)
	}
	proofCharge, err := db.reserveOrderV3ProofTx(tx, order)
	if err != nil {
		t.Fatal(err)
	}
	active := int64(1)
	if order.Status == acme.StatusValid || order.Status == acme.StatusInvalid {
		active = 0
	}
	if err := db.updateOrderV3QuotaTx(tx, order, active,
		int64(storedBytes)+proofCharge, false, false); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Update(tx); err != nil {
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
	if err != nil || len(first) != 1 || first[0] != "new-valid" || len(next) == 0 {
		t.Fatalf("first page = %v, %x, %v", first, next, err)
	}
	second, end, err := db.GetAccountOrderPage(context.Background(), "account", next, 1)
	if err != nil || len(second) != 1 || second[0] != "old-pending" || len(end) == 0 {
		t.Fatalf("second page = %v, %x, %v", second, end, err)
	}
	last, finalCursor, err := db.GetAccountOrderPage(context.Background(),
		"account", end, 1)
	if err != nil || len(last) != 0 || len(finalCursor) != 0 {
		t.Fatalf("terminal page = %v, %x, %v", last, finalCursor, err)
	}
	if _, _, err := db.GetAccountOrderPage(context.Background(), "account", nil, 17); err == nil {
		t.Fatal("oversized page was accepted")
	}
	if _, _, err := db.GetAccountOrderPage(context.Background(), "otherxx", next, 1); err == nil {
		t.Fatal("cross-account cursor was accepted")
	}
	if err := db.db.Del(orderV3MetaTable, orderV3CompleteKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.GetAccountOrderPage(context.Background(), "account", nil, 1); err == nil {
		t.Fatal("unmigrated index was accepted")
	}
}

func TestAccountOrderPageDoesNotReadLargeCore(t *testing.T) {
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
		ref, err := json.Marshal(authorizationOrderRef{Version: 3,
			OrderID: order.ID, AccountID: order.AccountID,
			ProvisionerID: order.ProvisionerID})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.db.Set(authorizationOrderV3Table, []byte(item.authzID), ref); err != nil {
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
