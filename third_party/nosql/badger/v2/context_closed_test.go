//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"errors"
	native "github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql/database"
	"path/filepath"
	"testing"
)

func TestContextClockedUpdateClosedHandle(t *testing.T) {
	db := new(DB)
	if err := db.Open(filepath.Join(t.TempDir(), "closed.db")); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	tx := new(database.Tx)
	tx.Set([]byte("bucket"), []byte("key"), []byte("value"))
	err := db.UpdateWithClockContext(t.Context(), tx)
	if !errors.Is(err, database.ErrTransactionClosed) || !errors.Is(err, native.ErrDBClosed) {
		t.Fatal("lost common/native no-write cause", err)
	}
}
