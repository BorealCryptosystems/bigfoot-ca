// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	v1 "github.com/dgraph-io/badger"
	opt1 "github.com/dgraph-io/badger/options"
	v2 "github.com/dgraph-io/badger/v2"
	opt2 "github.com/dgraph-io/badger/v2/options"
)

// Both versions can create a missing value log and delete orphan tables
// even during a read-only inspection. Check the physical layout first.
// No truncation, repair or garbage collection is requested on an unknown
// store. On Windows Badger lacks a shared read-only lock. For the probe
// only, the exclusive OS lock on the site's intent file covers both opens.
// All registry users, including offline tools, must take that lock.
func openBadger(dir string, engine Engine, create, ro bool) (backend, error) {
	if engine != BadgerV1 && engine != BadgerV2 {
		return backend{}, ErrInvalid
	}
	if !create && !validLayout(dir, engine) {
		return backend{}, ErrStore
	}
	if engine == BadgerV1 {
		return openV1(dir, ro)
	}
	return openV2(dir, ro)
}

func validLayout(dir string, engine Engine) bool {
	dirFile, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer dirFile.Close()
	tables := map[string]bool{}
	logs := false
	for {
		entries, err := dirFile.ReadDir(128)
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				return false
			}
			name := entry.Name()
			if strings.HasSuffix(name, ".sst") {
				if len(tables) >= 1<<20 {
					return false
				}
				tables[name] = true
			}
			if strings.HasSuffix(name, ".vlog") {
				var id uint32
				if _, err := fmt.Sscanf(name, "%d.vlog", &id); err != nil || fmt.Sprintf("%06d.vlog", id) != name {
					return false
				}
				logs = true
			}
		}
	}
	if !logs {
		return false
	}
	mf, err := os.Open(filepath.Join(dir, "MANIFEST"))
	if err != nil {
		return false
	}
	defer mf.Close()
	st, err := mf.Stat()
	// Badger replays this file into memory. Reject oversized manifests
	// before handing any length fields to its decoder.
	if err != nil || st.Size() < 8 || st.Size() > 64<<20 {
		return false
	}
	if engine == BadgerV1 {
		data, end, err := v1.ReplayManifestFile(mf)
		if err != nil || end != st.Size() {
			return false
		}
		for id := range data.Tables {
			name := fmt.Sprintf("%06d.sst", id)
			if !tables[name] {
				return false
			}
			delete(tables, name)
		}
	} else {
		data, end, err := v2.ReplayManifestFile(mf)
		if err != nil || end != st.Size() {
			return false
		}
		for id := range data.Tables {
			name := fmt.Sprintf("%06d.sst", id)
			if !tables[name] {
				return false
			}
			delete(tables, name)
		}
	}
	return len(tables) == 0
}

func openV1(dir string, ro bool) (backend, error) {
	opts := v1.DefaultOptions(dir).WithSyncWrites(true).WithTruncate(false).WithLogger(nil).
		WithReadOnly(ro).WithBypassLockGuard(ro && runtime.GOOS == "windows").
		WithTableLoadingMode(opt1.FileIO).WithValueLogLoadingMode(opt1.FileIO)
	db, err := v1.Open(opts)
	if err != nil {
		return backend{}, ErrStore
	}
	wrap := func(op func(func(*v1.Txn) error) error) func(func(transaction) error) error {
		return func(f func(transaction) error) error {
			return op(func(tx *v1.Txn) error {
				return f(transaction{
					get: func(k []byte) ([]byte, error) {
						item, err := tx.Get(k)
						if errors.Is(err, v1.ErrKeyNotFound) {
							return nil, ErrMissing
						}
						if err != nil || item.ValueSize() > maxRecord {
							return nil, ErrStore
						}
						value, err := item.ValueCopy(nil)
						if err != nil || len(value) > maxRecord {
							return nil, ErrStore
						}
						return value, nil
					},
					set: tx.Set,
					walk: func(visit func([]byte, []byte) error) error {
						opts := v1.DefaultIteratorOptions
						opts.PrefetchValues = false
						it := tx.NewIterator(opts)
						defer it.Close()
						for it.Rewind(); it.Valid(); it.Next() {
							item := it.Item()
							if item.ValueSize() > maxRecord || item.ExpiresAt() != 0 {
								return ErrStore
							}
							if err := item.Value(func(value []byte) error { return visit(item.Key(), value) }); err != nil {
								return err
							}
						}
						return nil
					},
				})
			})
		}
	}
	return backend{view: wrap(db.View), update: wrap(db.Update), close: db.Close}, nil
}

func openV2(dir string, ro bool) (backend, error) {
	opts := v2.DefaultOptions(dir).WithSyncWrites(true).WithTruncate(false).WithLogger(nil).
		WithReadOnly(ro).WithBypassLockGuard(ro && runtime.GOOS == "windows").
		WithTableLoadingMode(opt2.FileIO).WithValueLogLoadingMode(opt2.FileIO)
	db, err := v2.Open(opts)
	if err != nil {
		return backend{}, ErrStore
	}
	wrap := func(op func(func(*v2.Txn) error) error) func(func(transaction) error) error {
		return func(f func(transaction) error) error {
			return op(func(tx *v2.Txn) error {
				return f(transaction{
					get: func(k []byte) ([]byte, error) {
						item, err := tx.Get(k)
						if errors.Is(err, v2.ErrKeyNotFound) {
							return nil, ErrMissing
						}
						if err != nil || item.ValueSize() > maxRecord {
							return nil, ErrStore
						}
						value, err := item.ValueCopy(nil)
						if err != nil || len(value) > maxRecord {
							return nil, ErrStore
						}
						return value, nil
					},
					set: tx.Set,
					walk: func(visit func([]byte, []byte) error) error {
						opts := v2.DefaultIteratorOptions
						opts.PrefetchValues = false
						it := tx.NewIterator(opts)
						defer it.Close()
						for it.Rewind(); it.Valid(); it.Next() {
							item := it.Item()
							if item.ValueSize() > maxRecord || item.ExpiresAt() != 0 {
								return ErrStore
							}
							if err := item.Value(func(value []byte) error { return visit(item.Key(), value) }); err != nil {
								return err
							}
						}
						return nil
					},
				})
			})
		}
	}
	return backend{view: wrap(db.View), update: wrap(db.Update), close: db.Close}, nil
}
