// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
)

var (
	ErrInvalidTransaction  = errors.New("invalid transaction request")
	ErrTransactionClosed   = errors.New("transaction is closed")
	ErrTransactionReadOnly = errors.New("transaction is read-only")
	ErrTableNotFound       = errors.New("transaction table is missing")
	ErrRecordTooLarge      = errors.New("transaction record exceeds limit")
)

// TransactionLimits bounds each logical key and value before it is copied out
// of storage. Callers select limits from their record format, not remote input.
type TransactionLimits struct {
	MaxKeyBytes   int
	MaxValueBytes int
}

func (l TransactionLimits) Validate() error {
	if l.MaxKeyBytes <= 0 || l.MaxValueBytes <= 0 {
		return ErrInvalidTransaction
	}
	return nil
}

// ScanOptions selects at most Limit rows, starting at the first key >= Start.
// Empty Start selects the first row. Keys are ordered by their logical bytes.
type ScanOptions struct {
	Start []byte
	Limit int
}

// ReadTransaction is valid only within its View or Modify callback. Calls must
// be sequential. Returned bytes belong to the caller. Missing point keys return
// ErrNotFound; missing tables and storage failures are distinct errors.
// Scan copies one bounded row at a time; returning false stops successfully.
// Its visitor must not call other methods on the same transaction.
// A storage, validation or visitor error prevents commit even if ignored.
type ReadTransaction interface {
	TableExists(table []byte) (bool, error)
	Get(table, key []byte) ([]byte, error)
	Scan(table []byte, options ScanOptions, visit func(key, value []byte) (bool, error)) error
}

// WriteTransaction commits all changes together only if the callback succeeds.
// CreateTable is idempotent. A driver unable to create a table transactionally
// must return ErrOpNotSupported. Del is idempotent for absent keys.
type WriteTransaction interface {
	ReadTransaction
	CreateTable(table []byte) error
	Set(table, key, value []byte) error
	Del(table, key []byte) error
}

// AtomicStore provides callbacks over an owned store without exposing a native
// handle. Callbacks are never retried and must not perform signing or provider
// calls. Context cancellation is checked before the callback, during operations,
// and before commit. Native lock waits and a commit already in progress may not
// be interruptible. A commit error never authorizes repeating an external effect.
// Closing the store remains the responsibility of the caller that opened it.
type AtomicStore interface {
	Close() error
	View(context.Context, TransactionLimits, func(ReadTransaction) error) error
	Modify(context.Context, TransactionLimits, func(WriteTransaction) error) error
}

// TransactionalDB is the atomic callback capability of a general nosql DB.
type TransactionalDB interface {
	DB
	AtomicStore
}
