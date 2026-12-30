//go:build nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package memory

import (
	"bytes"
	"context"

	"github.com/smallstep/nosql/database"
)

// The legacy DB entry points retain explicit, finite record bounds.
var defaultLimits = database.TransactionLimits{MaxKeyBytes: 1024, MaxValueBytes: 2 << 20}

func (db *DB) Get(table, key []byte) (v []byte, err error) {
	err = db.View(context.Background(), defaultLimits, func(t database.ReadTransaction) error { v, err = t.Get(table, key); return err })
	return
}
func (db *DB) GetBounded(table, key []byte, max int) (v []byte, err error) {
	l := defaultLimits
	l.MaxValueBytes = max
	err = db.View(context.Background(), l, func(t database.ReadTransaction) error { v, err = t.Get(table, key); return err })
	return
}
func (db *DB) Set(table, key, value []byte) error {
	return db.Modify(context.Background(), defaultLimits, func(t database.WriteTransaction) error { return t.Set(table, key, value) })
}
func (db *DB) Del(table, key []byte) error {
	return db.Modify(context.Background(), defaultLimits, func(t database.WriteTransaction) error { return t.Del(table, key) })
}
func (db *DB) CreateTable(table []byte) error {
	return db.Modify(context.Background(), defaultLimits, func(t database.WriteTransaction) error { return t.CreateTable(table) })
}
func (db *DB) DeleteTable(table []byte) error {
	return db.transact(context.Background(), defaultLimits, true, func(t *transaction) error {
		if _, err := t.table(table); err != nil {
			return err
		}
		delete(t.data, string(table))
		return nil
	})
}
func (db *DB) List(table []byte) (entries []*database.Entry, err error) {
	err = db.View(context.Background(), defaultLimits, func(t database.ReadTransaction) error {
		return t.Scan(table, database.ScanOptions{Limit: int(^uint(0) >> 1)}, func(k, v []byte) (bool, error) {
			entries = append(entries, &database.Entry{Bucket: bytes.Clone(table), Key: k, Value: v})
			return true, nil
		})
	})
	if err != nil {
		return nil, err
	}
	return
}
func (db *DB) CmpAndSwap(table, key, old, value []byte) (actual []byte, swapped bool, err error) {
	err = db.Modify(context.Background(), defaultLimits, func(t database.WriteTransaction) error {
		var e error
		actual, e = t.Get(table, key)
		if e != nil && !database.IsErrNotFound(e) {
			return e
		}
		if (e == nil) != (old != nil) || !bytes.Equal(actual, old) {
			return nil
		}
		if e = t.Set(table, key, value); e != nil {
			return e
		}
		actual = append([]byte{}, value...)
		swapped = true
		return nil
	})
	if err != nil {
		actual = nil
		swapped = false
	}
	return
}
func (db *DB) Update(batch *database.Tx) error {
	if batch == nil {
		return database.ErrInvalidTransaction
	}
	results := make([][]byte, len(batch.Operations))
	swapped := make([]bool, len(batch.Operations))
	err := db.transact(context.Background(), defaultLimits, true, func(t *transaction) error {
		for i, q := range batch.Operations {
			if q == nil {
				return database.ErrInvalidTransaction
			}
			var e error
			switch q.Cmd {
			case database.CreateTable:
				e = t.CreateTable(q.Bucket)
			case database.DeleteTable:
				if _, e = t.table(q.Bucket); e == nil {
					delete(t.data, string(q.Bucket))
				}
			case database.Get:
				results[i], e = t.Get(q.Bucket, q.Key)
			case database.Set:
				e = t.Set(q.Bucket, q.Key, q.Value)
			case database.Delete:
				e = t.Del(q.Bucket, q.Key)
			case database.CmpAndSwap, database.CmpOrRollback:
				actual, readErr := t.Get(q.Bucket, q.Key)
				if readErr != nil && !database.IsErrNotFound(readErr) {
					return readErr
				}
				expected := q.CmpValue
				if q.Cmd == database.CmpOrRollback {
					expected = q.Value
				}
				matches := (readErr == nil) == (expected != nil) && bytes.Equal(actual, expected)
				results[i] = actual
				if q.Cmd == database.CmpOrRollback {
					if !matches {
						return database.ErrCompareFailed
					}
				} else if matches {
					e = t.Set(q.Bucket, q.Key, q.Value)
					swapped[i] = e == nil
					results[i] = append([]byte{}, q.Value...)
				}
			default:
				return database.ErrOpNotSupported
			}
			if e != nil {
				return e
			}
		}
		return nil
	})
	if err == nil {
		for i, q := range batch.Operations {
			q.Result = results[i]
			q.Swapped = swapped[i]
		}
	}
	return err
}
