//go:build !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"bytes"
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
	bolt "go.etcd.io/bbolt"
)

var _ database.TransactionalDB = (*DB)(nil)

type transaction struct {
	db       *DB
	native   *bolt.Tx
	ctx      context.Context
	limits   database.TransactionLimits
	writable bool
	failure  error
	visiting bool
}

func (db *DB) View(ctx context.Context, limits database.TransactionLimits, action func(database.ReadTransaction) error) error {
	if action == nil {
		return database.ErrInvalidTransaction
	}
	return db.transact(ctx, limits, false, func(tx *transaction) error {
		return action(tx)
	})
}

func (db *DB) Modify(ctx context.Context, limits database.TransactionLimits, action func(database.WriteTransaction) error) error {
	if action == nil {
		return database.ErrInvalidTransaction
	}
	return db.transact(ctx, limits, true, func(tx *transaction) error {
		return action(tx)
	})
}

func (db *DB) transact(ctx context.Context, limits database.TransactionLimits, writable bool, action func(*transaction) error) error {
	if db == nil || db.db == nil || ctx == nil || limits.Validate() != nil {
		return database.ErrInvalidTransaction
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	run := db.db.View
	if writable {
		run = db.db.Update
	}
	err := run(func(native *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		tx := &transaction{
			db:       db,
			native:   native,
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
		return err
	})
	if errors.Is(err, bolt.ErrDatabaseReadOnly) {
		return errors.Join(database.ErrTransactionReadOnly, err)
	}
	return err
}

func (tx *transaction) check() error {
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

func (tx *transaction) failed(err error) error {
	if err != nil && tx.failure == nil {
		tx.failure = err
	}
	return err
}

func (tx *transaction) tableName(table []byte) error {
	if err := tx.check(); err != nil {
		return err
	}
	if len(table) == 0 || len(table) > 255 {
		return tx.failed(database.ErrInvalidTransaction)
	}
	return nil
}

func (tx *transaction) table(table []byte) (*bolt.Bucket, error) {
	if err := tx.tableName(table); err != nil {
		return nil, err
	}
	bucket, err := tx.db.getBucket(tx.native, table)
	if database.IsErrNotFound(err) {
		return nil, tx.failed(errors.Join(database.ErrTableNotFound, err))
	}
	if err != nil {
		return nil, tx.failed(err)
	}
	return bucket, nil
}

func (tx *transaction) key(key []byte) error {
	if err := tx.check(); err != nil {
		return err
	}
	if len(key) == 0 || len(key) > tx.limits.MaxKeyBytes {
		return tx.failed(database.ErrInvalidTransaction)
	}
	return nil
}

func (tx *transaction) TableExists(table []byte) (bool, error) {
	if err := tx.tableName(table); err != nil {
		return false, err
	}
	_, err := tx.db.getBucket(tx.native, table)
	if database.IsErrNotFound(err) {
		return false, nil
	}
	return err == nil, tx.failed(err)
}

func (tx *transaction) Get(table, key []byte) ([]byte, error) {
	if err := tx.key(key); err != nil {
		return nil, err
	}
	bucket, err := tx.table(table)
	if err != nil {
		return nil, err
	}
	value := bucket.Get(key)
	if value == nil {
		if bucket.Bucket(key) != nil {
			return nil, tx.failed(database.ErrInvalidTransaction)
		}
		return nil, database.ErrNotFound
	}
	if len(value) > tx.limits.MaxValueBytes {
		return nil, tx.failed(database.ErrRecordTooLarge)
	}
	return bytes.Clone(value), nil
}

func (tx *transaction) GetPrefix(table, key []byte, maxPrefixBytes int) ([]byte, int64, error) {
	if err := tx.key(key); err != nil {
		return nil, 0, err
	}
	if maxPrefixBytes < 0 || maxPrefixBytes > tx.limits.MaxValueBytes {
		return nil, 0, tx.failed(database.ErrInvalidTransaction)
	}
	bucket, err := tx.table(table)
	if err != nil {
		return nil, 0, err
	}
	value := bucket.Get(key)
	if value == nil {
		if bucket.Bucket(key) != nil {
			return nil, 0, tx.failed(database.ErrInvalidTransaction)
		}
		return nil, 0, database.ErrNotFound
	}
	length := len(value)
	prefix := bytes.Clone(value[:min(length, maxPrefixBytes)])
	if prefix == nil {
		prefix = []byte{}
	}
	return prefix, int64(length), nil
}

func (tx *transaction) CreateTable(table []byte) error {
	if err := tx.tableName(table); err != nil {
		return err
	}
	if !tx.writable {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	return tx.failed(tx.db.createBucket(tx.native, table))
}

func (tx *transaction) Set(table, key, value []byte) error {
	if err := tx.key(key); err != nil {
		return err
	}
	if !tx.writable {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	if len(value) > tx.limits.MaxValueBytes {
		return tx.failed(database.ErrRecordTooLarge)
	}
	bucket, err := tx.table(table)
	if err != nil {
		return err
	}
	return tx.failed(bucket.Put(bytes.Clone(key), bytes.Clone(value)))
}

func (tx *transaction) Del(table, key []byte) error {
	if err := tx.key(key); err != nil {
		return err
	}
	if !tx.writable {
		return tx.failed(database.ErrTransactionReadOnly)
	}
	bucket, err := tx.table(table)
	if err != nil {
		return err
	}
	return tx.failed(bucket.Delete(key))
}

func (tx *transaction) Scan(table []byte, options database.ScanOptions, visit func([]byte, []byte) (bool, error)) error {
	if err := tx.check(); err != nil {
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
	bucket, err := tx.table(table)
	if err != nil {
		return err
	}
	cursor := bucket.Cursor()
	next := cursor.Next
	key, value := cursor.First()
	if options.Order == database.ScanDescending {
		next = cursor.Prev
		key, value = cursor.Last()
	}
	if len(start) != 0 {
		key, value = cursor.Seek(start)
		if options.Order == database.ScanDescending {
			if key == nil {
				key, value = cursor.Last()
			} else if bytes.Compare(key, start) > 0 || len(last) != 0 && bytes.Equal(key, last) {
				key, value = cursor.Prev()
			}
		}
	}
	for count := 0; key != nil && count < options.Limit; count++ {
		if err := tx.check(); err != nil {
			return err
		}
		if bytes.Compare(key, first) < 0 || len(last) != 0 && bytes.Compare(key, last) >= 0 {
			break
		}
		if len(key) > tx.limits.MaxKeyBytes || len(value) > tx.limits.MaxValueBytes {
			return tx.failed(database.ErrRecordTooLarge)
		}
		if value == nil {
			return tx.failed(database.ErrInvalidTransaction)
		}
		tx.visiting = true
		more, err := visit(bytes.Clone(key), bytes.Clone(value))
		tx.visiting = false
		if err != nil {
			return tx.failed(err)
		}
		if !more {
			return tx.check()
		}
		key, value = next()
	}
	return tx.check()
}
