// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestViewStorageMissingTableAndOversize(t *testing.T) {
	db, err := openViewStore(filepath.Join(t.TempDir(), "view.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	view := &View{db: db}
	err = view.read(func(tx database.ReadTransaction) error {
		_, err := viewRecord(tx, viewMeta, viewOrigin)
		return err
	})
	if !errors.Is(err, ErrView) || !errors.Is(err, database.ErrTableNotFound) {
		t.Fatalf("missing table became absent key: %v", err)
	}
	oversized := bytes.Repeat([]byte{1}, viewMetadataLimit+1)
	if err := db.Modify(context.Background(), database.TransactionLimits{
		MaxKeyBytes: 32, MaxValueBytes: len(oversized),
	}, func(tx database.WriteTransaction) error {
		if err := tx.CreateTable(viewMeta); err != nil {
			return err
		}
		return tx.Set(viewMeta, viewOrigin, oversized)
	}); err != nil {
		t.Fatal(err)
	}
	err = view.read(func(tx database.ReadTransaction) error {
		_, err := viewRecord(tx, viewMeta, viewOrigin)
		return err
	})
	if !errors.Is(err, ErrView) || !errors.Is(err, database.ErrRecordTooLarge) {
		t.Fatalf("oversize value lost cause: %v", err)
	}
}

func TestViewStorageCallerCRLLimit(t *testing.T) {
	db, err := openViewStore(filepath.Join(t.TempDir(), "view.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	view := &View{db: db}
	// A valid caller-supplied CRL limit must not be replaced by metadata's limit.
	size := viewMetadataLimit + 1
	value := bytes.Repeat([]byte{7}, size)
	key := []byte("public-crl")
	if err := view.writeLimit(size, func(tx database.WriteTransaction) error {
		if err := tx.CreateTable(directCRLBucket); err != nil {
			return err
		}
		return tx.Set(directCRLBucket, key, value)
	}); err != nil {
		t.Fatal(err)
	}
	if err := view.readLimit(size, func(tx database.ReadTransaction) error {
		stored, err := viewRecord(tx, directCRLBucket, key)
		if err != nil {
			return err
		}
		if !bytes.Equal(stored, value) {
			return errors.New("CRL bytes changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	called := false
	err = view.readLimit(0, func(database.ReadTransaction) error { called = true; return nil })
	if !errors.Is(err, ErrView) || called {
		t.Fatalf("invalid limit reached callback: %v", err)
	}
	err = view.readLimit(size-1, func(tx database.ReadTransaction) error {
		_, err := viewRecord(tx, directCRLBucket, key)
		return err
	})
	if !errors.Is(err, database.ErrRecordTooLarge) {
		t.Fatalf("caller limit ignored: %v", err)
	}
}
