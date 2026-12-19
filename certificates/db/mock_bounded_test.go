// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestMockNoSQLDBGetBounded(t *testing.T) {
	missing := &MockNoSQLDB{
		MGet: func(_, _ []byte) ([]byte, error) {
			return nil, database.ErrNotFound
		},
	}
	if _, err := missing.GetBounded([]byte("records"), []byte("key"), 2);
		!errors.Is(err, database.ErrNotFound) {
		t.Fatalf("missing key was not preserved: %v", err)
	}
	store := &MockNoSQLDB{
		MGet: func(_, _ []byte) ([]byte, error) {
			return []byte("abc"), nil
		},
	}
	if _, err := store.GetBounded([]byte("records"), []byte("key"), 2); err == nil {
		t.Fatal("oversized value was accepted")
	}
	if value, err := store.GetBounded([]byte("records"), []byte("key"), 3);
		err != nil || string(value) != "abc" {
		t.Fatalf("bounded value: %q, %v", value, err)
	}
}
