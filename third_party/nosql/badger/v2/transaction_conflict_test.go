//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"errors"
	"testing"

	"github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql/database"
)

func TestTransactionConflictClassification(t *testing.T) {
	db := &DB{}
	if err := db.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	key := []byte("snapshot")
	if err := db.db.Update(func(tx *badger.Txn) error { return tx.Set(key, []byte("original")) }); err != nil {
		t.Fatal(err)
	}
	pending := db.db.NewTransaction(true)
	defer pending.Discard()
	if _, err := pending.Get(key); err != nil {
		t.Fatal(err)
	}
	if err := pending.Set(key, []byte("loser")); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Update(func(tx *badger.Txn) error { return tx.Set(key, []byte("winner")) }); err != nil {
		t.Fatal(err)
	}
	provider := pending.Commit()
	if !errors.Is(provider, badger.ErrConflict) {
		t.Fatalf("expected a real snapshot conflict: %v", provider)
	}
	classified := classifyTransactionConflict(provider)
	if !errors.Is(classified, database.ErrTransactionConflict) || !errors.Is(classified, provider) {
		t.Fatal("conflict certainty or original cause was lost")
	}
	if err := db.db.View(func(tx *badger.Txn) error {
		item, err := tx.Get(key)
		if err != nil {
			return err
		}
		return item.Value(func(value []byte) error {
			if string(value) != "winner" {
				return errors.New("failed transaction wrote data")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	storageFailure := errors.New("storage acknowledgment unavailable")
	if classifyTransactionConflict(nil) != nil || classifyTransactionConflict(storageFailure) != storageFailure ||
		errors.Is(classifyTransactionConflict(storageFailure), database.ErrTransactionConflict) {
		t.Fatal("storage uncertainty was turned into a definite refusal")
	}
}
