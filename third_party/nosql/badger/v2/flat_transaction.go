//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"bytes"
	"context"
	"errors"

	native "github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql/database"
)

type flatTransaction struct {
	native   *native.Txn
	table    []byte
	ctx      context.Context
	limits   database.TransactionLimits
	writable bool
	failure  error
	visiting bool
}

func (store *flatStore) View(ctx context.Context, limits database.TransactionLimits, action func(database.ReadTransaction) error) error {
	if action == nil {
		return database.ErrInvalidTransaction
	}
	return store.transact(ctx, limits, false, func(tx *flatTransaction) error { return action(tx) })
}

func (store *flatStore) Modify(ctx context.Context, limits database.TransactionLimits, action func(database.WriteTransaction) error) error {
	if action == nil {
		return database.ErrInvalidTransaction
	}
	return store.transact(ctx, limits, true, func(tx *flatTransaction) error { return action(tx) })
}

func (store *flatStore) transact(ctx context.Context, limits database.TransactionLimits, writable bool, action func(*flatTransaction) error) error {
	if store == nil || store.native == nil || store.closed.Load() {
		return database.ErrTransactionClosed
	}
	if ctx == nil || limits.Validate() != nil {
		return database.ErrInvalidTransaction
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if writable && store.readOnly {
		return database.ErrTransactionReadOnly
	}
	transaction := store.native.NewTransaction(writable)
	defer transaction.Discard()
	tx := &flatTransaction{
		native:   transaction,
		table:    store.table,
		ctx:      ctx,
		limits:   limits,
		writable: writable,
	}
	defer func() { tx.native = nil }()
	err := action(tx)
	if tx.failure != nil && !errors.Is(err, tx.failure) {
		err = errors.Join(err, tx.failure)
	}
	if canceled := ctx.Err(); canceled != nil && !errors.Is(err, canceled) {
		err = errors.Join(err, canceled)
	}
	if err != nil || !writable {
		return err
	}
	// A native snapshot is committed once. Rejection or uncertain completion
	// never repeats the callback or any effect performed by its caller.
	return classifyTransactionConflict(transaction.Commit())
}

func (tx *flatTransaction) failed(err error) error {
	if err != nil && tx.failure == nil {
		tx.failure = err
	}
	return err
}

func (tx *flatTransaction) check() error {
	if tx.native == nil {
		return database.ErrTransactionClosed
	}
	if tx.failure != nil {
		return tx.failure
	}
	if tx.visiting {
		return tx.failed(database.ErrInvalidTransaction)
	}
	return tx.ctx.Err()
}

func (tx *flatTransaction) tableExists(table []byte) (bool, error) {
	if err := tx.check(); err != nil {
		return false, err
	}
	if len(table) == 0 || len(table) > 255 {
		return false, tx.failed(database.ErrInvalidTransaction)
	}
	return bytes.Equal(table, tx.table), nil
}

func (tx *flatTransaction) requireTable(table []byte) error {
	exists, err := tx.tableExists(table)
	if err != nil {
		return err
	}
	if !exists {
		return tx.failed(database.ErrTableNotFound)
	}
	return nil
}

func (tx *flatTransaction) key(key []byte) error {
	if err := tx.check(); err != nil {
		return err
	}
	if len(key) == 0 || len(key) > tx.limits.MaxKeyBytes {
		return tx.failed(database.ErrInvalidTransaction)
	}
	return nil
}

func (tx *flatTransaction) TableExists(table []byte) (bool, error) { return tx.tableExists(table) }

func (tx *flatTransaction) CreateTable(table []byte) error {
	exists, err := tx.tableExists(table)
	if err != nil {
		return err
	}
	if !tx.writable {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	if !exists {
		return tx.failed(database.ErrOpNotSupported)
	}
	// The configured flat keyspace already exists. Creating its logical name
	// does not add a marker that could collide with an existing application key.
	return nil
}

func (tx *flatTransaction) Get(table, key []byte) ([]byte, error) {
	if err := tx.requireTable(table); err != nil {
		return nil, err
	}
	if err := tx.key(key); err != nil {
		return nil, err
	}
	item, err := tx.native.Get(key)
	if errors.Is(err, native.ErrKeyNotFound) {
		return nil, errors.Join(database.ErrNotFound, err)
	}
	if err != nil {
		return nil, tx.failed(err)
	}
	if item.ExpiresAt() != 0 {
		return nil, tx.failed(database.ErrInvalidStoreLayout)
	}
	// Badger v2.2007.4 ValueSize subtracts 6 header bytes; its varint
	// header is at most 21 bytes. Allow that 15-byte overestimate, then
	// validate the exact size. Subtraction avoids overflowing the limit.
	if item.ValueSize()-15 > int64(tx.limits.MaxValueBytes) {
		return nil, tx.failed(database.ErrRecordTooLarge)
	}
	var value []byte
	err = item.Value(func(raw []byte) error {
		if len(raw) > tx.limits.MaxValueBytes {
			return database.ErrRecordTooLarge
		}
		value = bytes.Clone(raw)
		return nil
	})
	if err != nil {
		return nil, tx.failed(err)
	}
	if value == nil {
		value = []byte{}
	}
	return value, nil
}

func (tx *flatTransaction) GetPrefix(table, key []byte, maxPrefixBytes int) ([]byte, int64, error) {
	if err := tx.requireTable(table); err != nil {
		return nil, 0, err
	}
	if err := tx.key(key); err != nil {
		return nil, 0, err
	}
	if maxPrefixBytes < 0 || maxPrefixBytes > tx.limits.MaxValueBytes {
		return nil, 0, tx.failed(database.ErrInvalidTransaction)
	}
	item, err := tx.native.Get(key)
	if errors.Is(err, native.ErrKeyNotFound) {
		return nil, 0, errors.Join(database.ErrNotFound, err)
	}
	if err != nil {
		return nil, 0, tx.failed(err)
	}
	if item.ExpiresAt() != 0 {
		return nil, 0, tx.failed(database.ErrInvalidStoreLayout)
	}
	// ValueSize is an estimate for value-log records. Obtain the exact length
	// from the engine's value view without copying the full value to the caller.
	var length int64
	var prefix []byte
	err = item.Value(func(value []byte) error {
		length = int64(len(value))
		prefix = bytes.Clone(value[:min(len(value), maxPrefixBytes)])
		return nil
	})
	if err != nil {
		return nil, 0, tx.failed(err)
	}
	if prefix == nil {
		prefix = []byte{}
	}
	return prefix, length, nil
}

func (tx *flatTransaction) Set(table, key, value []byte) error {
	if err := tx.requireTable(table); err != nil {
		return err
	}
	if err := tx.key(key); err != nil {
		return err
	}
	if !tx.writable {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	if len(value) > tx.limits.MaxValueBytes {
		return tx.failed(database.ErrRecordTooLarge)
	}
	return tx.failed(tx.native.Set(bytes.Clone(key), bytes.Clone(value)))
}

func (tx *flatTransaction) Del(table, key []byte) error {
	if err := tx.requireTable(table); err != nil {
		return err
	}
	if err := tx.key(key); err != nil {
		return err
	}
	if !tx.writable {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	return tx.failed(tx.native.Delete(bytes.Clone(key)))
}

func (tx *flatTransaction) Scan(table []byte, options database.ScanOptions, visit func([]byte, []byte) (bool, error)) error {
	if err := tx.requireTable(table); err != nil {
		return err
	}
	if visit == nil || options.Validate(tx.limits.MaxKeyBytes) != nil {
		return tx.failed(database.ErrInvalidTransaction)
	}
	first, last := bytes.Clone(options.First), bytes.Clone(options.Last)
	start := options.Start
	if options.Order == database.ScanAscending {
		if bytes.Compare(start, first) < 0 {
			start = first
		}
	} else if len(last) != 0 && (len(start) == 0 || bytes.Compare(start, last) >= 0) {
		start = last
	}
	iteratorOptions := native.DefaultIteratorOptions
	iteratorOptions.PrefetchValues = false
	iteratorOptions.Reverse = options.Order == database.ScanDescending
	iterator := tx.native.NewIterator(iteratorOptions)
	defer iterator.Close()
	iterator.Rewind()
	if len(start) != 0 {
		iterator.Seek(start)
	}
	if options.Order == database.ScanDescending && len(last) != 0 &&
		iterator.Valid() && bytes.Equal(iterator.Item().Key(), last) {
		iterator.Next()
	}
	for count := 0; iterator.Valid() && count < options.Limit; count++ {
		if err := tx.check(); err != nil {
			return err
		}
		item := iterator.Item()
		if bytes.Compare(item.Key(), first) < 0 || len(last) != 0 && bytes.Compare(item.Key(), last) >= 0 {
			break
		}
		if len(item.Key()) > tx.limits.MaxKeyBytes {
			return tx.failed(database.ErrRecordTooLarge)
		}
		if item.ExpiresAt() != 0 {
			return tx.failed(database.ErrInvalidStoreLayout)
		}
		key := item.KeyCopy(nil)
		if item.ValueSize()-15 > int64(tx.limits.MaxValueBytes) {
			return tx.failed(database.ErrRecordTooLarge)
		}
		var value []byte
		err := item.Value(func(raw []byte) error {
			if len(raw) > tx.limits.MaxValueBytes {
				return database.ErrRecordTooLarge
			}
			value = bytes.Clone(raw)
			return nil
		})
		if err != nil {
			return tx.failed(err)
		}
		if value == nil {
			value = []byte{}
		}
		tx.visiting = true
		more, err := visit(key, value)
		tx.visiting = false
		if err != nil {
			return tx.failed(err)
		}
		if !more {
			return tx.check()
		}
		iterator.Next()
	}
	return tx.check()
}
