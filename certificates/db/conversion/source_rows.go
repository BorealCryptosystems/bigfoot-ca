// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	v1 "github.com/dgraph-io/badger"
	opt1 "github.com/dgraph-io/badger/options"
	v2 "github.com/dgraph-io/badger/v2"
	opt2 "github.com/dgraph-io/badger/v2/options"
	bolt "go.etcd.io/bbolt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

type sourceCollector struct {
	rows      sourceRows
	markers   map[string]bool
	remaining int
	budget    int
}

func (c *sourceCollector) append(table, key, value []byte) error {
	if c.remaining <= 0 || len(table) == 0 || len(table) > c.budget ||
		len(key) > c.budget-len(table) || len(value) > c.budget-len(table)-len(key) {
		return errSource
	}
	c.remaining--
	c.budget -= len(table) + len(key) + len(value)
	if c.rows[string(table)] == nil {
		c.rows[string(table)] = make(map[string][]byte)
	}
	if len(key) == 0 {
		if len(value) != 0 || c.markers[string(table)] {
			return errSource
		}
		c.markers[string(table)] = true
		return nil
	}
	entries := c.rows[string(table)]
	if _, found := entries[string(key)]; found {
		return errSource
	}
	entries[string(key)] = bytes.Clone(value)
	return nil
}

// The embedded NoSQL Badger drivers frame bucket and key separately.
// A table marker consists of a single nonempty length-prefixed field.
func (c *sourceCollector) badger(raw, value []byte) error {
	if len(raw) < 3 {
		return errSource
	}
	n := int(binary.LittleEndian.Uint16(raw))
	if n == 0 || n > len(raw)-2 {
		return errSource
	}
	table, rest := raw[2:2+n], raw[2+n:]
	if len(rest) == 0 {
		return c.append(table, nil, value)
	}
	if len(rest) < 3 || int(binary.LittleEndian.Uint16(rest)) != len(rest)-2 {
		return errSource
	}
	return c.append(table, rest[2:], value)
}

func sourceReadRows(path string, engine registry.Engine, limits SourceLimits) (sourceRows, error) {
	c := sourceCollector{
		rows: make(sourceRows), markers: make(map[string]bool),
		remaining: limits.MaxRows, budget: limits.MaxBytes,
	}
	var err error
	switch engine {
	case registry.Bolt:
		err = c.bolt(path)
	case registry.BadgerV1, registry.BadgerV2:
		if !sourceManifest(path, engine) {
			return nil, errSource
		}
		if engine == registry.BadgerV1 {
			err = c.v1(path)
		} else {
			err = c.v2(path)
		}
	default:
		return nil, errSource
	}
	if err != nil || len(c.rows) == 0 || len(c.markers) != len(c.rows) {
		return nil, errSource
	}
	return c.rows, nil
}

func (c *sourceCollector) bolt(path string) error {
	db, err := bolt.Open(path, 0600, &bolt.Options{
		ReadOnly: true,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			return os.OpenFile(name, flags&^os.O_CREATE, mode)
		},
	})
	if err != nil {
		return errSource
	}
	err = db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			if c.append(name, nil, nil) != nil {
				return errSource
			}
			return b.ForEach(func(k, v []byte) error {
				if v == nil || len(k) == 0 {
					return errSource
				}
				return c.append(name, k, v)
			})
		})
	})
	if db.Close() != nil || err != nil {
		return errSource
	}
	return nil
}

// Require every SST in the manifest and vice versa before Badger can
// discard an unreferenced table. The copy is already bounded by MaxFiles.
func sourceManifest(path string, engine registry.Engine) bool {
	files, err := os.ReadDir(path)
	if err != nil {
		return false
	}
	tables := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".sst") {
			tables[f.Name()] = true
		}
	}
	mf, err := os.Open(filepath.Join(path, "MANIFEST"))
	if err != nil {
		return false
	}
	st, err := mf.Stat()
	valid := err == nil && st.Size() >= 8 && st.Size() <= 64<<20
	if valid && engine == registry.BadgerV1 {
		m, n, err := v1.ReplayManifestFile(mf)
		valid = err == nil && n == st.Size() && len(m.Tables) == len(tables)
		for id := range m.Tables {
			delete(tables, fmt.Sprintf("%06d.sst", id))
		}
	} else if valid {
		m, n, err := v2.ReplayManifestFile(mf)
		valid = err == nil && n == st.Size() && len(m.Tables) == len(tables)
		for id := range m.Tables {
			delete(tables, fmt.Sprintf("%06d.sst", id))
		}
	}
	return mf.Close() == nil && valid && len(tables) == 0
}

func (c *sourceCollector) v1(path string) error {
	// This directory is a fresh private copy. No shared lock is available
	// on Windows for a read-only Badger handle.
	opts := v1.DefaultOptions(path).WithReadOnly(true).WithBypassLockGuard(true).
		WithLogger(nil).WithTruncate(false).
		WithTableLoadingMode(opt1.FileIO).WithValueLogLoadingMode(opt1.FileIO)
	db, err := v1.Open(opts)
	if err != nil {
		return errSource
	}
	err = db.View(func(tx *v1.Txn) error {
		opts := v1.DefaultIteratorOptions
		opts.PrefetchValues = false
		it := tx.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			item := it.Item()
			if item.ExpiresAt() != 0 || item.ValueSize() > int64(c.budget) || item.Value(func(v []byte) error {
				return c.badger(item.Key(), v)
			}) != nil {
				return errSource
			}
		}
		return nil
	})
	if db.Close() != nil || err != nil {
		return errSource
	}
	return nil
}

func (c *sourceCollector) v2(path string) error {
	// This directory is a fresh private copy. No shared lock is available
	// on Windows for a read-only Badger handle.
	opts := v2.DefaultOptions(path).WithReadOnly(true).WithBypassLockGuard(true).
		WithLogger(nil).WithTruncate(false).
		WithTableLoadingMode(opt2.FileIO).WithValueLogLoadingMode(opt2.FileIO)
	db, err := v2.Open(opts)
	if err != nil {
		return errSource
	}
	err = db.View(func(tx *v2.Txn) error {
		opts := v2.DefaultIteratorOptions
		opts.PrefetchValues = false
		it := tx.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			item := it.Item()
			if item.ExpiresAt() != 0 || item.ValueSize() > int64(c.budget) || item.Value(func(v []byte) error {
				return c.badger(item.Key(), v)
			}) != nil {
				return errSource
			}
		}
		return nil
	})
	if db.Close() != nil || err != nil {
		return errSource
	}
	return nil
}
