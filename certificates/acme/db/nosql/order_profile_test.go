// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestOrderProfileV3PersistenceAndImmutability(t *testing.T) {
	store := newAccountOrderIndexTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	order := &dbOrder{
		ID:            "profile-order",
		AccountID:     "account",
		ProvisionerID: "acme/mtc",
		Status:        acme.StatusPending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		Identifiers: []acme.Identifier{
			{Type: acme.DNS, Value: "example.test"},
		},
		Profile: acme.MTCShortLivedProfile,
	}
	putIndexedOrder(t, store, order)
	ctx := context.Background()
	read, err := store.GetOrder(ctx, order.ID)
	if err != nil || read.Profile != acme.MTCShortLivedProfile {
		t.Fatalf("profile not reloaded: %+v, %v", read, err)
	}
	read.Profile = ""
	if err := store.UpdateOrder(ctx, read); err == nil {
		t.Fatal("order profile was changed after creation")
	}
	read, err = store.GetOrder(ctx, order.ID)
	if err != nil || read.Profile != acme.MTCShortLivedProfile {
		t.Fatalf("rejected update changed profile: %+v, %v", read, err)
	}
}

func TestReplacementOrderPreservesACMEProfile(t *testing.T) {
	ctx := context.Background()
	store := newEABAccountTestDB(t)
	account := newBoundAccountTestAccount(t, "provisioner")
	if err := store.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	order, authorizations := newReplacementTestOrder(account)
	order.Profile = acme.MTCShortLivedProfile
	if err := store.CreateOrderReplacing(ctx, order, authorizations,
		order.Replaces); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.GetOrder(ctx, order.ID)
	if err != nil || loaded.Profile != acme.MTCShortLivedProfile {
		t.Fatalf("replacement profile not persisted: %+v, %v", loaded, err)
	}
}
