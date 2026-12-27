// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestPrivateSnapshot(t *testing.T) {
	for _, driver := range []string{nosql.BBoltDriver, nosql.BadgerV1Driver, nosql.BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "store")
			limits := database.SnapshotLimits{
				MaxRows:  5,
				MaxBytes: 18,
			}
			store, err := nosql.New(driver, path, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
			if errors.Is(err, database.ErrOpNotSupported) {
				rows, err := nosql.ReadPrivateSnapshot(t.Context(), driver, path, limits)
				if !errors.Is(err, database.ErrOpNotSupported) || rows != nil {
					t.Fatal("omitted driver did not refuse")
				}
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("omitted driver created files")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			func() {
				defer func() {
					if err := store.Close(); err != nil {
						t.Error(err)
					}
				}()
				for _, table := range []string{"a", "b", "empty"} {
					if err := store.CreateTable([]byte(table)); err != nil {
						t.Fatal(err)
					}
				}
				if err := store.Set([]byte("a"), []byte("key"), []byte("value")); err != nil {
					t.Fatal(err)
				}
				if err := store.Set([]byte("b"), []byte{0}, []byte{}); err != nil {
					t.Fatal(err)
				}
			}()
			before := flatFiles(t, dir)
			expected := database.SnapshotRows{
				"a":     {"key": []byte("value")},
				"b":     {string([]byte{0}): []byte{}},
				"empty": {},
			}
			rows, err := nosql.ReadPrivateSnapshot(t.Context(), driver, path, limits)
			if err != nil {
				t.Fatal(err)
			}
			// Empty values may be nil or non-nil, but their keys must remain present.
			value, present := rows["b"][string([]byte{0})]
			if !present || len(value) != 0 {
				t.Fatal("empty record lost")
			}
			rows["b"][string([]byte{0})] = []byte{}
			if !reflect.DeepEqual(rows, expected) {
				t.Fatal("logical snapshot differs")
			}
			rows["a"]["key"][0] = 'X'
			again, err := nosql.ReadPrivateSnapshot(t.Context(), driver, path, limits)
			if err != nil || string(again["a"]["key"]) != "value" {
				t.Fatal("returned bytes were not owned by the caller", err)
			}
			for name, bad := range map[string]database.SnapshotLimits{
				"rows":       {MaxRows: 4, MaxBytes: 18},
				"bytes":      {MaxRows: 5, MaxBytes: 17},
				"zero rows":  {MaxBytes: 18},
				"zero bytes": {MaxRows: 5},
			} {
				t.Run(name, func(t *testing.T) {
					rows, err := nosql.ReadPrivateSnapshot(t.Context(), driver, path, bad)
					if !errors.Is(err, database.ErrInvalidSnapshot) || rows != nil {
						t.Fatal("limit produced a partial or successful result")
					}
				})
			}
			if !reflect.DeepEqual(before, flatFiles(t, dir)) {
				t.Fatal("snapshot modified closed fixture")
			}
		})
	}
}

func TestPrivateSnapshotRefuses(t *testing.T) {
	limits := database.SnapshotLimits{
		MaxRows:  10,
		MaxBytes: 100,
	}
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2", "mysql", "postgresql", "unknown"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "missing")
			rows, err := nosql.ReadPrivateSnapshot(t.Context(), driver, path, limits)
			if err == nil || rows != nil {
				t.Fatal("missing or unsupported store accepted")
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("inspection created the missing store")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			rows, err = nosql.ReadPrivateSnapshot(ctx, driver, path, limits)
			if !errors.Is(err, context.Canceled) || rows != nil {
				t.Fatal("cancellation not preserved")
			}
		})
	}
	if rows, err := nosql.ReadPrivateSnapshot(nil, "bbolt", "missing", limits); !errors.Is(err, database.ErrInvalidSnapshot) || rows != nil {
		t.Fatal("nil context accepted")
	}
}
