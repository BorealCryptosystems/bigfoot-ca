// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
	"testing"
)

func TestContextInitializationValidation(t *testing.T) {
	makeTx := func() *Tx {
		tx := new(Tx)
		tx.CreateTable([]byte("new-table"))
		tx.Cmp([]byte("new-table"), []byte("key"), nil)
		tx.Set([]byte("new-table"), []byte("key"), []byte("value"))
		return tx
	}
	if err := PrepareContextInitialization(t.Context(), makeTx()); err != nil {
		t.Fatal(err)
	}
	if err := PrepareContextUpdate(t.Context(), makeTx()); !errors.Is(err, ErrOpNotSupported) {
		t.Fatal("data-only contract changed", err)
	}
	for name, mutate := range map[string]func(*Tx){
		"nil operation":   func(tx *Tx) { tx.Operations[1] = nil },
		"delete schema":   func(tx *Tx) { tx.Operations[0].Cmd = DeleteTable },
		"no comparisons":  func(tx *Tx) { tx.Operations[1].Cmd = Set },
		"no writes":       func(tx *Tx) { tx.Operations[2].Cmd = CmpOrRollback },
		"late comparison": func(tx *Tx) { tx.Cmp([]byte("new-table"), []byte("later"), nil) },
		"foreign table":   func(tx *Tx) { tx.Operations[2].Bucket = []byte("foreign") },
		"empty key":       func(tx *Tx) { tx.Operations[2].Key = nil },
		"second schema":   func(tx *Tx) { tx.CreateTable([]byte("another")) },
		"empty table":     func(tx *Tx) { tx.Operations[0].Bucket = nil },
	} {
		t.Run(name, func(t *testing.T) {
			tx := makeTx()
			mutate(tx)
			tx.Operations[0].Result = []byte("old result")
			tx.Operations[0].Swapped = true
			if err := PrepareContextInitialization(t.Context(), tx); err == nil {
				t.Fatal("invalid initialization accepted")
			}
			if tx.Operations[0].Result != nil || tx.Operations[0].Swapped {
				t.Fatal("old provisional output retained")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := PrepareContextInitialization(ctx, makeTx()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := PrepareContextInitialization(nil, makeTx()); !errors.Is(err, ErrInvalidTransaction) {
		t.Fatal(err)
	}
	if err := PrepareContextInitialization(t.Context(), nil); !errors.Is(err, ErrInvalidTransaction) {
		t.Fatal(err)
	}
}
