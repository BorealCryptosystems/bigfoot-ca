// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
)

func TestIsErrNotFound(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "generic", err: ErrNotFound, want: true},
		{name: "wrapped generic", err: fmt.Errorf("lookup: %w", ErrNotFound), want: true},
		{name: "SQL missing row", err: sql.ErrNoRows, want: true},
		{name: "wrapped SQL missing row", err: fmt.Errorf("lookup: %w", sql.ErrNoRows), want: true},
		{name: "joined SQL missing row", err: errors.Join(errors.New("lookup failed"), sql.ErrNoRows), want: true},
		{name: "nil"},
		{name: "same message", err: errors.New(ErrNotFound.Error())},
		{name: "closed transaction", err: sql.ErrTxDone},
		{name: "conflict", err: ErrTransactionConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsErrNotFound(tt.err); got != tt.want {
				t.Fatalf("IsErrNotFound() = %v, want %v", got, tt.want)
			}
		})
	}
}
