// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package effect

import (
	"bytes"

	"github.com/smallstep/nosql/database"
	"go.etcd.io/bbolt"
)

// nativeTransaction borrows its caller's existing transaction; it owns neither
// the database nor commit. Effect state transitions are shared with nosql users.
type nativeTransaction struct {
	tx *bbolt.Tx
}

func (adapter nativeTransaction) TableExists(table []byte) (bool, error) {
	return adapter.tx.Bucket(table) != nil, nil
}
func (adapter nativeTransaction) Get(table, key []byte) ([]byte, error) {
	bucket := adapter.tx.Bucket(table)
	if bucket == nil {
		return nil, database.ErrTableNotFound
	}
	data := bucket.Get(key)
	if data == nil {
		return nil, database.ErrNotFound
	}
	if len(data) > MaxPublicSnapshotBytes {
		return nil, database.ErrRecordTooLarge
	}
	return bytes.Clone(data), nil
}
func (adapter nativeTransaction) GetPrefix(table, key []byte, maxPrefixBytes int) ([]byte, int64, error) {
	if maxPrefixBytes < 0 || maxPrefixBytes > MaxPublicSnapshotBytes {
		return nil, 0, database.ErrInvalidTransaction
	}
	bucket := adapter.tx.Bucket(table)
	if bucket == nil {
		return nil, 0, database.ErrTableNotFound
	}
	value := bucket.Get(key)
	if value == nil {
		return nil, 0, database.ErrNotFound
	}
	prefix := bytes.Clone(value[:min(len(value), maxPrefixBytes)])
	if prefix == nil {
		prefix = []byte{}
	}
	return prefix, int64(len(value)), nil
}

func (adapter nativeTransaction) CreateTable(table []byte) error {
	_, err := adapter.tx.CreateBucketIfNotExists(table)
	return err
}
func (adapter nativeTransaction) Set(table, key, value []byte) error {
	bucket := adapter.tx.Bucket(table)
	if bucket == nil {
		return database.ErrTableNotFound
	}
	return bucket.Put(key, value)
}
func (adapter nativeTransaction) Del(table, key []byte) error {
	bucket := adapter.tx.Bucket(table)
	if bucket == nil {
		return database.ErrTableNotFound
	}
	return bucket.Delete(key)
}
func (adapter nativeTransaction) Scan(table []byte, options database.ScanOptions, visit func([]byte, []byte) (bool, error)) error {
	if options.Validate(32) != nil || options.Order != database.ScanAscending || visit == nil {
		return database.ErrInvalidTransaction
	}
	bucket := adapter.tx.Bucket(table)
	if bucket == nil {
		return database.ErrTableNotFound
	}
	cursor := bucket.Cursor()
	key, value := cursor.First()
	if len(options.Start) != 0 {
		key, value = cursor.Seek(options.Start)
	}
	for count := 0; key != nil && count < options.Limit; count++ {
		if len(key) > 32 || len(value) > MaxPublicSnapshotBytes || value == nil {
			return database.ErrRecordTooLarge
		}
		more, err := visit(bytes.Clone(key), bytes.Clone(value))
		if err != nil {
			return err
		}
		if !more {
			return nil
		}
		key, value = cursor.Next()
	}
	return nil
}

func Init(tx *bbolt.Tx) error { return InitTransaction(nativeTransaction{tx: tx}) }
func Lookup(tx *bbolt.Tx, id [32]byte) (Result, bool, error) {
	return LookupTransaction(nativeTransaction{tx: tx}, id)
}
func Begin(tx *bbolt.Tx, claim Claim) (Result, bool, error) {
	return BeginTransaction(nativeTransaction{tx: tx}, claim)
}
func Complete(tx *bbolt.Tx, claim Claim, result []byte) error {
	return CompleteTransaction(nativeTransaction{tx: tx}, claim, result)
}
func ReadPublicSnapshot(tx *bbolt.Tx) (PublicSnapshot, bool, error) {
	return ReadPublicSnapshotTransaction(nativeTransaction{tx: tx})
}
func WritePublicSnapshot(tx *bbolt.Tx, value PublicSnapshot) ([]byte, error) {
	return WritePublicSnapshotTransaction(nativeTransaction{tx: tx}, value)
}
