//go:build !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"errors"
	"github.com/smallstep/nosql/database"
	native "go.etcd.io/bbolt/errors"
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
	if !errors.Is(err, database.ErrTransactionClosed) || !errors.Is(err, native.ErrDatabaseNotOpen) {
		t.Fatal("lost common/native no-write cause", err)
	}
}
