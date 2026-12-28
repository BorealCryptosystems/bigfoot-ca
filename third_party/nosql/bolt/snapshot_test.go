//go:build !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql/database"
	native "go.etcd.io/bbolt"
)

func TestPrivateSnapshotNestedBucket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store")
	store, err := native.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = store.Update(func(tx *native.Tx) error {
		table, err := tx.CreateBucket([]byte("table"))
		if err != nil {
			return err
		}
		_, err = table.CreateBucket([]byte("nested"))
		return err
	})
	closeErr := store.Close()
	if err != nil || closeErr != nil {
		t.Fatal(errors.Join(err, closeErr))
	}
	rows, err := ReadPrivateSnapshot(t.Context(), path, database.SnapshotLimits{
		MaxRows:  10,
		MaxBytes: 100,
	})
	if !errors.Is(err, database.ErrInvalidSnapshot) || rows != nil {
		t.Fatal("nested bucket silently flattened")
	}
}
