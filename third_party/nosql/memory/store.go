//go:build nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package memory provides an explicitly enabled ephemeral transaction store.
package memory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"sync"

	"github.com/smallstep/nosql/database"
)

type tables map[string]map[string][]byte

// DB owns its data; names never connect independently opened instances.
// Callbacks are serialized, cancellable while queued, and never retried.
type DB struct {
	owned  bool
	init   sync.Once
	gate   chan struct{}
	data   tables
	opened bool
	closed bool
}

func (db *DB) acquire(ctx context.Context) error {
	if db == nil || ctx == nil {
		return database.ErrInvalidTransaction
	}
	db.init.Do(func() {
		db.gate = make(chan struct{}, 1)
		db.gate <- struct{}{}
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-db.gate:
	}
	if err := ctx.Err(); err != nil {
		db.release()
		return err
	}
	return nil
}
func (db *DB) release() { db.gate <- struct{}{} }

func (db *DB) Open(name string, options ...database.Option) error {
	opts := database.Options{}
	for _, option := range options {
		if option == nil {
			return database.ErrInvalidTransaction
		}
		if err := option(&opts); err != nil {
			return err
		}
	}
	if name != "" || opts.File != nil || opts.Database != "" || opts.ValueDir != "" || opts.MaxOpenConns != 0 || opts.SQLOperationTimeout != 0 || opts.SQLSchemaValidationOnly || opts.BadgerFileLoadingMode != "" {
		return database.ErrOpNotSupported
	}
	if err := db.acquire(context.Background()); err != nil {
		return err
	}
	defer db.release()
	if db.opened || db.closed {
		return database.ErrInvalidTransaction
	}
	db.data = make(tables)
	db.opened = true
	return nil
}
func (db *DB) Close() error {
	if err := db.acquire(context.Background()); err != nil {
		return err
	}
	defer db.release()
	if !db.opened || db.closed {
		return database.ErrTransactionClosed
	}
	db.closed = true
	db.data = nil
	return nil
}
func (db *DB) TransactionScope() database.TransactionScope {
	if db == nil {
		return database.UnavailableTransactions
	}
	return database.EphemeralTransactions
}
func (db *DB) View(ctx context.Context, l database.TransactionLimits, f func(database.ReadTransaction) error) error {
	if f == nil {
		return database.ErrInvalidTransaction
	}
	return db.transact(ctx, l, false, func(t *transaction) error { return f(t) })
}
func (db *DB) Modify(ctx context.Context, l database.TransactionLimits, f func(database.WriteTransaction) error) error {
	if f == nil {
		return database.ErrInvalidTransaction
	}
	return db.transact(ctx, l, true, func(t *transaction) error { return f(t) })
}
func (db *DB) transact(ctx context.Context, l database.TransactionLimits, write bool, f func(*transaction) error) error {
	if l.Validate() != nil {
		return database.ErrInvalidTransaction
	}
	if err := db.acquire(ctx); err != nil {
		return err
	}
	defer db.release()
	if !db.opened || db.closed {
		return database.ErrTransactionClosed
	}
	state := db.data
	if write {
		state = maps.Clone(db.data)
		for name, rows := range state {
			state[name] = maps.Clone(rows)
		}
	}
	t := &transaction{data: state, ctx: ctx, limits: l, writable: write, active: true}
	defer func() {
		t.active = false
		t.data = nil
	}()
	err := f(t)
	err = errors.Join(err, t.failure, ctx.Err())
	if err == nil && write {
		db.data = state
	}
	return err
}

type transaction struct {
	data                       tables
	ctx                        context.Context
	limits                     database.TransactionLimits
	writable, active, visiting bool
	failure                    error
}

func (t *transaction) failed(err error) error {
	if err != nil && t.failure == nil {
		t.failure = err
	}
	return err
}
func (t *transaction) check() error {
	if !t.active {
		return database.ErrTransactionClosed
	}
	if t.failure != nil {
		return t.failure
	}
	if t.visiting {
		return t.failed(database.ErrInvalidTransaction)
	}
	return t.failed(t.ctx.Err())
}
func (t *transaction) name(table []byte) error {
	if err := t.check(); err != nil {
		return err
	}
	if len(table) == 0 || len(table) > 255 {
		return t.failed(database.ErrInvalidTransaction)
	}
	return nil
}
func (t *transaction) table(table []byte) (map[string][]byte, error) {
	if err := t.name(table); err != nil {
		return nil, err
	}
	rows, ok := t.data[string(table)]
	if !ok {
		return nil, t.failed(database.ErrTableNotFound)
	}
	return rows, nil
}
func (t *transaction) key(key []byte) error {
	if err := t.check(); err != nil {
		return err
	}
	if len(key) == 0 || len(key) > t.limits.MaxKeyBytes {
		return t.failed(database.ErrInvalidTransaction)
	}
	return nil
}
func (t *transaction) write() error {
	if err := t.check(); err != nil {
		return err
	}
	if !t.writable {
		return t.failed(database.ErrTransactionReadOnly)
	}
	return nil
}
func (t *transaction) TableExists(table []byte) (bool, error) {
	if err := t.name(table); err != nil {
		return false, err
	}
	_, ok := t.data[string(table)]
	return ok, nil
}
func (t *transaction) CreateTable(table []byte) error {
	if err := t.name(table); err != nil {
		return err
	}
	if err := t.write(); err != nil {
		return err
	}
	if _, ok := t.data[string(table)]; !ok {
		t.data[string(table)] = make(map[string][]byte)
	}
	return nil
}
func (t *transaction) Get(table, key []byte) ([]byte, error) {
	v, n, err := t.GetPrefix(table, key, t.limits.MaxValueBytes)
	if err != nil {
		return nil, err
	}
	if n > int64(t.limits.MaxValueBytes) {
		return nil, t.failed(database.ErrRecordTooLarge)
	}
	return v, nil
}
func (t *transaction) GetPrefix(table, key []byte, max int) ([]byte, int64, error) {
	if err := t.key(key); err != nil {
		return nil, 0, err
	}
	if max < 0 || max > t.limits.MaxValueBytes {
		return nil, 0, t.failed(database.ErrInvalidTransaction)
	}
	rows, err := t.table(table)
	if err != nil {
		return nil, 0, err
	}
	v, ok := rows[string(key)]
	if !ok {
		return nil, 0, database.ErrNotFound
	}
	prefix := append([]byte{}, v[:min(len(v), max)]...)
	return prefix, int64(len(v)), nil
}
func (t *transaction) Set(table, key, value []byte) error {
	if err := t.key(key); err != nil {
		return err
	}
	if err := t.write(); err != nil {
		return err
	}
	if len(value) > t.limits.MaxValueBytes {
		return t.failed(database.ErrRecordTooLarge)
	}
	rows, err := t.table(table)
	if err != nil {
		return err
	}
	rows[string(key)] = append([]byte{}, value...)
	return nil
}
func (t *transaction) Del(table, key []byte) error {
	if err := t.key(key); err != nil {
		return err
	}
	if err := t.write(); err != nil {
		return err
	}
	rows, err := t.table(table)
	if err != nil {
		return err
	}
	delete(rows, string(key))
	return nil
}
func (t *transaction) Scan(table []byte, o database.ScanOptions, visit func([]byte, []byte) (bool, error)) error {
	if err := t.check(); err != nil {
		return err
	}
	if visit == nil || o.Validate(t.limits.MaxKeyBytes) != nil {
		return t.failed(database.ErrInvalidTransaction)
	}
	o.Start = bytes.Clone(o.Start)
	o.First = bytes.Clone(o.First)
	o.Last = bytes.Clone(o.Last)
	rows, err := t.table(table)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if o.Order == database.ScanDescending {
		slices.Reverse(keys)
	}
	count := 0
	for _, key := range keys {
		if err := t.check(); err != nil {
			return err
		}
		k := []byte(key)
		if bytes.Compare(k, o.First) < 0 || len(o.Last) > 0 && bytes.Compare(k, o.Last) >= 0 {
			continue
		}
		if len(o.Start) > 0 && (o.Order == database.ScanAscending && bytes.Compare(k, o.Start) < 0 || o.Order == database.ScanDescending && bytes.Compare(k, o.Start) > 0) {
			continue
		}
		v := rows[key]
		if len(k) > t.limits.MaxKeyBytes || len(v) > t.limits.MaxValueBytes {
			return t.failed(database.ErrRecordTooLarge)
		}
		t.visiting = true
		more, e := visit(bytes.Clone(k), bytes.Clone(v))
		t.visiting = false
		if e != nil {
			return t.failed(e)
		}
		if err := t.check(); err != nil {
			return err
		}
		count++
		if !more || count == o.Limit {
			break
		}
	}
	return t.check()
}

var _ database.TransactionalDB = (*DB)(nil)

// AcquireAtomicOwner prevents two registries from owning this same store.
func (db *DB) AcquireAtomicOwner() (io.Closer, error) {
	if err := db.acquire(context.Background()); err != nil {
		return nil, err
	}
	defer db.release()
	if !db.opened || db.closed {
		return nil, database.ErrTransactionClosed
	}
	if db.owned {
		return nil, database.ErrCompareFailed
	}
	db.owned = true
	return &owner{db: db}, nil
}

type owner struct {
	db   *DB
	once sync.Once
}

func (o *owner) Close() error {
	o.once.Do(func() {
		_ = o.db.acquire(context.Background())
		o.db.owned = false
		o.db.release()
	})
	return nil
}
