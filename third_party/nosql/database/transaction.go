// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"bytes"
	"context"
	"errors"
	"io"
	"time"
)

var (
	ErrInvalidTransaction  = errors.New("invalid transaction request")
	ErrTransactionClosed   = errors.New("transaction is closed")
	ErrTransactionReadOnly = errors.New("transaction is read-only")
	ErrTableNotFound       = errors.New("transaction table is missing")
	ErrRecordTooLarge      = errors.New("transaction record exceeds limit")
	// ErrTransactionAborted marks a server-confirmed serialization/deadlock
	// abort of the whole transaction. It never describes an uncertain commit
	// and never authorizes repeating an external effect. The caller may only
	// recompute a storage-only decision from a fresh snapshot.
	ErrTransactionAborted = errors.New("transaction was aborted by storage")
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

// ScanOrder specifies bytewise key order within a transaction snapshot.
type ScanOrder uint8

const (
	ScanAscending ScanOrder = iota
	ScanDescending
)

// ScanOptions selects at most Limit rows. Start is inclusive: the first key
// >= Start in ascending order, or <= Start in descending order. Empty Start
// selects the first or last key respectively. Zero Order preserves ascending
// behavior. No driver may silently substitute another order.
// First (inclusive) and Last (exclusive) restrict the interval independently
// of Order and Start. An empty bound is unbounded. Drivers exclude foreign
// rows before copying values or applying record size limits. Scans capture
// the bounds before invoking the visitor; changing its input cannot widen them.
type ScanOptions struct {
	Start []byte
	First []byte
	Last  []byte
	Limit int
	Order ScanOrder
}

// Validate checks the direction and bounds before opening a native iterator.
func (options ScanOptions) Validate(maxKeyBytes int) error {
	if maxKeyBytes <= 0 || options.Limit <= 0 || len(options.Start) > maxKeyBytes ||
		len(options.First) > maxKeyBytes || len(options.Last) > maxKeyBytes ||
		len(options.First) != 0 && len(options.Last) != 0 && bytes.Compare(options.First, options.Last) >= 0 ||
		options.Order != ScanAscending && options.Order != ScanDescending {
		return ErrInvalidTransaction
	}
	return nil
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
	// GetPrefix returns an owned prefix and the total value length in bytes.
	// maxPrefixBytes is in [0, MaxValueBytes]; zero reads the length only.
	// The whole value may exceed MaxValueBytes without being copied to the
	// caller. This does not guarantee partial I/O inside the storage engine.
	GetPrefix(table, key []byte, maxPrefixBytes int) ([]byte, int64, error)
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
// Modify on a read-only store returns ErrTransactionReadOnly. A driver that
// reports a native cause preserves it in the error chain.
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

// AtomicSchema prepares or validates the capacity needed by an atomic consumer.
// prepare is only permitted on an initialization connection. Validation never
// changes the schema; an existing incompatible table is not silently altered.
type AtomicSchema interface {
	EnsureTransactionCapacity(table []byte, limits TransactionLimits, prepare bool) error
}

// AtomicOwnership is an exclusive owner within one ephemeral store instance.
// It is not durable fencing and cannot coordinate independently opened stores.
type AtomicOwnership interface {
	AcquireAtomicOwner() (io.Closer, error)
}

// TransactionClock is an optional capability of a callback transaction. It
// reads the storage server wall clock inside that same transaction, rather
// than a client clock or the snapshot start time. It is valid only during
// the callback and obeys its cancellation and error-poisoning rules.
type TransactionClock interface {
	ServerNow() (time.Time, error)
}
