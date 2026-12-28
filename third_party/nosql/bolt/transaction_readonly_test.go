//go:build !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
	native "go.etcd.io/bbolt"
)

func TestTransactionReadOnlyStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	store := &DB{}
	if err := store.Open(path); err != nil {
		t.Fatal(err)
	}
	table, key, value := []byte("records"), []byte("key"), []byte("original")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(table, key, value); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Open(path, database.WithFileOptions(database.FileOptions{
		ExistingOnly: true,
		ReadOnly:     true,
		LockTimeout:  time.Second,
	})); err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	limits := database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: 64,
	}
	called := false
	err := store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		called = true
		return tx.Set(table, key, []byte("forbidden"))
	})
	if called || !errors.Is(err, database.ErrTransactionReadOnly) || !errors.Is(err, native.ErrDatabaseReadOnly) {
		t.Fatalf("read-only classification: called=%v error=%v", called, err)
	}
	if err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
		found, err := tx.Get(table, key)
		if err != nil {
			return err
		}
		if string(found) != "original" {
			t.Fatal("read-only inspection changed evidence")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	err = store.Modify(cancelled, limits, func(database.WriteTransaction) error {
		called = true
		return nil
	})
	if called || !errors.Is(err, context.Canceled) || errors.Is(err, database.ErrTransactionReadOnly) {
		t.Fatalf("cancellation precedence: called=%v error=%v", called, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	err = store.View(t.Context(), limits, func(database.ReadTransaction) error {
		called = true
		return nil
	})
	if called || !errors.Is(err, native.ErrDatabaseNotOpen) || errors.Is(err, database.ErrTransactionReadOnly) {
		t.Fatalf("closed-store classification: called=%v error=%v", called, err)
	}
	writable := &DB{}
	if err := writable.Open(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := writable.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := writable.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		return tx.Set(table, key, []byte("permitted"))
	}); err != nil {
		t.Fatal(err)
	}
	if found, err := writable.Get(table, key); err != nil || string(found) != "permitted" {
		t.Fatal("writable store", err)
	}
}
