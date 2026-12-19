// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

func newReplacementTestOrder(account *acme.Account) (
	*acme.Order, []*acme.Authorization,
) {
	identifier := acme.Identifier{Type: acme.DNS, Value: "example.test"}
	order := &acme.Order{
		AccountID: account.ID, ProvisionerID: account.ProvisionerID,
		Status: acme.StatusPending, Replaces: "AQ.AQ",
		Identifiers: []acme.Identifier{identifier},
		ExpiresAt:   time.Now().Add(time.Hour),
	}
	authorizations := []*acme.Authorization{{
		AccountID: account.ID, Identifier: identifier,
		Status: acme.StatusPending, ExpiresAt: order.ExpiresAt,
		Challenges: []*acme.Challenge{{
			AccountID: account.ID, Type: acme.DNS01,
			Status: acme.StatusPending, Token: "challenge-token",
		}},
	}}
	return order, authorizations
}

func TestReplacementOrderCreationAndRelease(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	account := newBoundAccountTestAccount(t, "provisioner")
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	order, authorizations := newReplacementTestOrder(account)
	if err := db.CreateOrderReplacing(ctx, order, authorizations,
		order.Replaces); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.GetOrder(ctx, order.ID)
	if err != nil || loaded.Replaces != order.Replaces ||
		len(loaded.AuthorizationIDs) != 1 {
		t.Fatalf("replacement order was not persisted: %v", err)
	}
	if _, err := db.GetAuthorization(ctx, authorizations[0].ID); err != nil {
		t.Fatalf("replacement authorization was not persisted: %v", err)
	}
	if indexed, err := db.db.Get(orderReplacementTable,
		[]byte("AQ.AQ")); err != nil || string(indexed) != order.ID {
		t.Fatalf("public ARI identifier was not reserved: %v", err)
	}
	second, secondAuthz := newReplacementTestOrder(account)
	if err := db.CreateOrderReplacing(ctx, second, secondAuthz,
		second.Replaces); err == nil {
		t.Fatal("duplicate predecessor was accepted")
	} else if problem, ok := err.(*acme.Error); !ok ||
		problem.StatusCode() != 409 {
		t.Fatalf("duplicate predecessor returned wrong problem: %v", err)
	}
	if second.ID != "" {
		if _, err := db.db.Get(orderCoreV3Table, []byte(second.ID)); !nosql.IsErrNotFound(err) {
			t.Fatalf("refused replacement order state is uncertain: %v", err)
		}
	}
	if err := db.ReleaseOrderReplacement(ctx, order.ID); err == nil {
		t.Fatal("pending order released its predecessor")
	}
	order.Status = acme.StatusInvalid
	if err := db.UpdateOrder(ctx, order); err != nil {
		t.Fatal(err)
	}
	if err := db.ReleaseOrderReplacement(ctx, order.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.ReleaseOrderReplacement(ctx, order.ID); err != nil {
		t.Fatalf("repeat release of invalid order: %v", err)
	}
	third, thirdAuthz := newReplacementTestOrder(account)
	if err := db.CreateOrderReplacing(ctx, third, thirdAuthz,
		third.Replaces); err != nil {
		t.Fatalf("invalid order did not release predecessor: %v", err)
	}
}

func TestReplacementOrderConcurrentReservation(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	other, err := New(db.db)
	if err != nil {
		t.Fatal(err)
	}
	account := newBoundAccountTestAccount(t, "provisioner")
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	clients := []*DB{db, other}
	var results [2]error
	var orders [2]*acme.Order
	var authzs [2][]*acme.Authorization
	var group sync.WaitGroup
	for i := range clients {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			order, authz := newReplacementTestOrder(account)
			orders[index], authzs[index] = order, authz
			results[index] = clients[index].CreateOrderReplacing(ctx,
				order, authz, order.Replaces)
		}(i)
	}
	group.Wait()
	successes := 0
	for _, result := range results {
		if result == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("one predecessor produced %d replacement orders: %v",
			successes, results)
	}
	for i, result := range results {
		if result == nil || orders[i] == nil || orders[i].ID == "" {
			continue
		}
		for _, slot := range []struct {
			table []byte
			id    string
		}{
			{orderCoreV3Table, orders[i].ID},
			{authzTable, authzs[i][0].ID},
			{challengeTable, authzs[i][0].Challenges[0].ID},
		} {
			if _, err := db.db.Get(slot.table, []byte(slot.id)); !nosql.IsErrNotFound(err) {
				t.Fatalf("losing replacement resource state is uncertain: %v", err)
			}
		}
	}
}

func TestReplacementOrderRejectsOversizedChallengeBeforeWrites(t *testing.T) {
	db := newEABAccountTestDB(t)
	order, authorizations := newReplacementTestOrder(&acme.Account{
		ID: "account", ProvisionerID: "provisioner",
	})
	authorizations[0].Challenges[0].Token = strings.Repeat("x",
		maxReplacementFieldBytes+1)
	if err := db.CreateOrderReplacing(context.Background(), order,
		authorizations, order.Replaces); err == nil {
		t.Fatal("oversized challenge token was accepted")
	}
	if order.ID != "" || authorizations[0].ID != "" {
		t.Fatal("invalid replacement allocated persistent identifiers")
	}
}
