//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	native "github.com/dgraph-io/badger/v2"
	"github.com/dgraph-io/badger/v2/options"
	"github.com/smallstep/nosql/database"
)

func TestPrivateSnapshotMalformedRows(t *testing.T) {
	marker := []byte{1, 0, 't'}
	framed := []byte{1, 0, 't', 1, 0, 'k'}
	for _, name := range []string{"short", "zero table", "bad key length", "nonempty marker", "missing marker", "ttl"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store")
			store, err := native.Open(native.DefaultOptions(path).WithLogger(nil).
				WithTableLoadingMode(options.FileIO).WithValueLogLoadingMode(options.FileIO))
			if err != nil {
				t.Fatal(err)
			}
			err = store.Update(func(tx *native.Txn) error {
				switch name {
				case "short":
					return tx.Set([]byte{1}, nil)
				case "zero table":
					return tx.Set([]byte{0, 0, 'x'}, nil)
				case "bad key length":
					return tx.Set([]byte{1, 0, 't', 2, 0, 'k'}, nil)
				case "nonempty marker":
					return tx.Set(marker, []byte("value"))
				case "missing marker":
					return tx.Set(framed, []byte("value"))
				case "ttl":
					if err := tx.Set(marker, nil); err != nil {
						return err
					}
					return tx.SetEntry(native.NewEntry(framed, []byte("value")).WithTTL(time.Hour))
				default:
					return errors.New("unknown fixture")
				}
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
				t.Fatal("malformed rows produced a snapshot", err)
			}
		})
	}
}
