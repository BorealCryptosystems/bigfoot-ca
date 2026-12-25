// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestReplacementOwner(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	account := newBoundAccountTestAccount(t, "provisioner")
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	create := func() *acme.Order {
		o, authz := newReplacementTestOrder(account)
		o.ReplacementOverlap = true
		if err := db.CreateOrderReplacing(ctx, o, authz, o.Replaces); err != nil {
			t.Fatal(err)
		}
		got, err := db.GetOrder(ctx, o.ID)
		if err != nil || !got.ReplacementOverlap || got.Replaces != o.Replaces {
			t.Fatalf("replacement policy not durable: %v", err)
		}
		return got
	}
	first := create()
	first.Status = acme.StatusInvalid
	first.ReplacementOverlap = false
	if err := db.UpdateOrder(ctx, first); err == nil {
		t.Fatal("changed initial policy accepted")
	}
	first.ReplacementOverlap = true
	if err := db.UpdateOrder(ctx, first); err != nil {
		t.Fatal(err)
	}
	key := []byte(first.Replaces)
	if _, err := db.db.Get(orderReplacementTable, key); !nosql.IsErrNotFound(err) {
		t.Fatalf("invalidation did not release the link in the same transaction: %v", err)
	}
	next := create()
	if err := db.ReleaseOrderReplacement(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	owner, err := db.db.Get(orderReplacementTable, key)
	if err != nil || string(owner) != next.ID {
		t.Fatal("stale release damaged new owner")
	}
	for _, table := range [][]byte{classicFinalizationTable, slhFinalizationTable} {
		if err := db.db.Set(table, []byte(next.ID), []byte("unresolved")); err != nil {
			t.Fatal(err)
		}
		next.Status = acme.StatusInvalid
		if err := db.UpdateOrder(ctx, next); err == nil {
			t.Fatal("uncertain issuance released replacement")
		}
		owner, err = db.db.Get(orderReplacementTable, key)
		if err != nil || string(owner) != next.ID {
			t.Fatal("indeterminate effect lost its reservation")
		}
		if err := db.db.Del(table, []byte(next.ID)); err != nil {
			t.Fatal(err)
		}
	}
	// Compare an obsolete owner in the same transaction as invalidation.
	snapshot, err := db.getDBOrder(ctx, next.ID)
	if err != nil {
		t.Fatal(err)
	}
	update := snapshot.clone()
	update.Status = acme.StatusInvalid
	if err = db.setOrderV3Retention(ctx, update); err != nil {
		t.Fatal(err)
	}
	tx := new(database.Tx)
	if err = db.transitionOrderV3Tx(tx, snapshot, update); err != nil {
		t.Fatal(err)
	}
	if err = db.db.Set(orderReplacementTable, key, []byte(first.ID)); err != nil {
		t.Fatal(err)
	}
	if err = db.db.Update(tx); err == nil {
		t.Fatal("stale owner transition committed")
	}
	if got, err := db.getDBOrder(ctx, next.ID); err != nil || got.Status != acme.StatusPending {
		t.Fatalf("invalidation did not roll back: %v", err)
	}
}

func TestReplacementExpiry(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	account := newBoundAccountTestAccount(t, "provisioner")
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	first, authz := newReplacementTestOrder(account)
	first.ExpiresAt = clock.Now().Add(2 * time.Second)
	if err := db.CreateOrderReplacing(ctx, first, authz, first.Replaces); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(first.ExpiresAt.Add(time.Second)))
	second, authz := newReplacementTestOrder(account)
	if err := db.CreateOrderReplacing(ctx, second, authz, second.Replaces); err != nil {
		t.Fatal(err)
	}
	stale, err := db.GetOrder(ctx, first.ID)
	if err != nil || stale.Status != acme.StatusInvalid {
		t.Fatalf("previous order not invalidated: %v", err)
	}
	got, err := db.db.Get(orderReplacementTable, []byte(first.Replaces))
	if err != nil || string(got) != second.ID {
		t.Fatalf("new owner missing: %v", err)
	}
}

func TestReplacementMandate(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	account := newBoundAccountTestAccount(t, "provisioner")
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	o, authz := newReplacementTestOrder(account)
	if err := db.CreateOrderReplacing(ctx, o, authz, o.Replaces); err != nil {
		t.Fatal(err)
	}
	az, err := db.GetAuthorization(ctx, o.AuthorizationIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	az.Status = acme.StatusValid
	if err = db.UpdateValidatedAuthorization(ctx, az); err != nil {
		t.Fatal(err)
	}
	o.Status = acme.StatusReady
	if err = db.UpdateOrder(ctx, o); err != nil {
		t.Fatal(err)
	}
	if err = db.CheckOrderMandate(ctx, o); err != nil {
		t.Fatal(err)
	}
	key := []byte(az.ID)
	original, err := db.db.Get(authzTable, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*dbAuthz){
		func(row *dbAuthz) { row.Identifier = acme.Identifier{} },
		func(row *dbAuthz) { row.Identifier.Value = "foreign.example" },
		func(row *dbAuthz) { row.Wildcard = true },
		func(row *dbAuthz) { row.AccountID = "foreign" },
		func(row *dbAuthz) { row.Status = acme.StatusDeactivated },
		func(row *dbAuthz) { row.ExpiresAt = time.Now().Add(-time.Second) },
	} {
		var row dbAuthz
		if err = json.Unmarshal(original, &row); err != nil {
			t.Fatal(err)
		}
		change(&row)
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		if err = db.db.Set(authzTable, key, raw); err != nil {
			t.Fatal(err)
		}
		if err = db.CheckOrderMandate(ctx, o); err == nil {
			t.Fatal("invalid authorization accepted")
		}
	}
	if err = db.db.Set(authzTable, key, original); err != nil {
		t.Fatal(err)
	}
	if err = db.db.Del(orderReplacementTable, []byte(o.Replaces)); err != nil {
		t.Fatal(err)
	}
	if err = db.CheckOrderMandate(ctx, o); err == nil {
		t.Fatal("order lost its reservation but retained authority")
	}
}
