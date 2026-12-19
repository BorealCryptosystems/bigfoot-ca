// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

type replacementReleaseDB struct {
	*MockDB
	released string
	err      error
}

func (*replacementReleaseDB) CreateOrderReplacing(context.Context, *Order,
	[]*Authorization, string) error {
	return nil
}

func (*replacementReleaseDB) CreatePoPOrderReplacing(context.Context, *Order,
	[]*Authorization, [sha256.Size]byte, string) error {
	return nil
}

func (db *replacementReleaseDB) ReleaseOrderReplacement(_ context.Context, id string) error {
	db.released = id
	return db.err
}

func TestReleaseInvalidReplacement(t *testing.T) {
	db := &replacementReleaseDB{MockDB: &MockDB{}}
	order := &Order{ID: "order", Replaces: "AQ.AQ", Status: StatusPending}
	if err := releaseInvalidReplacement(context.Background(), db, order); err != nil || db.released != "" {
		t.Fatalf("pending order released: %q, %v", db.released, err)
	}
	order.Status = StatusInvalid
	if err := releaseInvalidReplacement(context.Background(), db, order); err != nil || db.released != "order" {
		t.Fatalf("invalid order not released: %q, %v", db.released, err)
	}
	db.err = errors.New("storage unavailable")
	if err := releaseInvalidReplacement(context.Background(), db, order); err == nil {
		t.Fatal("release failure was ignored")
	}
	if err := releaseInvalidReplacement(context.Background(), &MockDB{}, order); err == nil {
		t.Fatal("replacement store absence was ignored")
	}
}
