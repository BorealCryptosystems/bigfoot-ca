// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestNosqlRegistrySnapshotWalk(t *testing.T) {
	table := []byte("bigfoot-registry-v1")
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "ledger.db"))
	must(t, err)
	adapter, err := transactionalBackend(store, table, true)
	must(t, err)
	t.Cleanup(func() { must(t, adapter.close()) })
	keys := [][]byte{[]byte("a"), []byte("a\x00"), []byte("aa"), bytes.Repeat([]byte{0xff}, maxIndexKey)}
	must(t, adapter.update(func(tx transaction) error {
		for _, key := range keys {
			if err := tx.set(key, []byte("value")); err != nil {
				return err
			}
		}
		return nil
	}))
	must(t, adapter.view(func(tx transaction) error {
		seen := 0
		err := tx.walk(func(key, value []byte) error {
			if seen >= len(keys) || !bytes.Equal(key, keys[seen]) || string(value) != "value" {
				t.Fatal("walk skipped, duplicated, or changed a record")
			}
			related, err := tx.get(keys[0])
			if err != nil || string(related) != "value" {
				t.Fatal("related read left the snapshot")
			}
			seen++
			key[0], value[0] = 0, 0
			return nil
		})
		if seen != len(keys) {
			t.Fatal("incomplete walk")
		}
		return err
	}))
	refused := errors.New("visitor refused publication")
	err = adapter.update(func(tx transaction) error {
		if err := tx.set([]byte("staged"), []byte("must roll back")); err != nil {
			return err
		}
		return tx.walk(func([]byte, []byte) error { return refused })
	})
	if !errors.Is(err, refused) {
		t.Fatal("visitor diagnostic was lost")
	}
	must(t, adapter.view(func(tx transaction) error {
		if _, err := tx.get([]byte("staged")); err != ErrMissing {
			t.Fatal("failed transaction committed a row")
		}
		if err := tx.set(keys[0], []byte("forbidden")); !errors.Is(err, database.ErrTransactionReadOnly) {
			t.Fatal("read-only view permitted a mutation")
		}
		value, err := tx.get(keys[0])
		if err != nil || string(value) != "value" {
			t.Fatal("visitor mutated storage")
		}
		return nil
	}))
	// An existing malformed record is inserted through the real generic store.
	// The registry must refuse it before handing the oversized key to a visitor.
	large := bytes.Repeat([]byte{0xff}, maxIndexKey+1)
	must(t, store.Set(table, large, []byte("oversized key")))
	err = adapter.view(func(tx transaction) error {
		return tx.walk(func(key, _ []byte) error {
			if len(key) > maxIndexKey {
				t.Fatal("oversized key escaped the store boundary")
			}
			return nil
		})
	})
	if !errors.Is(err, ErrStore) {
		t.Fatal("corrupt record was not refused")
	}
}
