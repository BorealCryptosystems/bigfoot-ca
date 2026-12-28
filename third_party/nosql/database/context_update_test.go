// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
	"testing"
)

func TestContextTimePreparation(t *testing.T) {
	for _, command := range []TxCmd{Get, Set, Delete, CmpAndSwap, CmpOrRollback, BeforeServerTime, AtOrAfterServerTime, ServerTimeWindow, CreateTable, DeleteTable, 999} {
		t.Run(command.String(), func(t *testing.T) {
			op := &TxEntry{
				Cmd:     command,
				Result:  []byte("stale"),
				Swapped: true,
			}
			tx := &Tx{Operations: []*TxEntry{op}}
			expected := error(nil)
			switch command {
			case CreateTable, DeleteTable, 999:
				expected = ErrOpNotSupported
			}
			if err := PrepareContextUpdateWithTime(t.Context(), tx); !errors.Is(err, expected) {
				t.Fatalf("command validation: %v", err)
			}
			if op.Result != nil || op.Swapped {
				t.Fatal("stale outputs retained")
			}
			switch command {
			case BeforeServerTime, AtOrAfterServerTime, ServerTimeWindow:
				if err := PrepareContextUpdate(t.Context(), tx); !errors.Is(err, ErrOpNotSupported) {
					t.Fatalf("data-only validator accepted clock: %v", err)
				}
			}
		})
	}
	for _, tx := range []*Tx{nil, {}, {Operations: []*TxEntry{nil}}} {
		if err := PrepareContextUpdateWithTime(t.Context(), tx); !errors.Is(err, ErrInvalidTransaction) {
			t.Fatalf("invalid batch: %v", err)
		}
	}
	tx := new(Tx)
	tx.Set([]byte("table"), []byte("key"), []byte("value"))
	if err := PrepareContextUpdateWithTime(nil, tx); !errors.Is(err, ErrInvalidTransaction) {
		t.Fatalf("nil context: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := PrepareContextUpdateWithTime(ctx, tx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
