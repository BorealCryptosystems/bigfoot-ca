// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"github.com/smallstep/nosql/database"
)

type authorityFence struct {
	lease    database.FencedAuthorityLease
	bucket   []byte
	key      []byte
	expected []byte
	close    sync.Once
}

// EnableSQLAuthorityFence binds every subsequent SQL mutation performed
// through this authority store to the exact durable MTC owner generation.
// The caller acquires the session lock before installing the fence.
func (db *DB) EnableSQLAuthorityFence(lease database.AuthorityLease,
	bucket, key, expected []byte,
) error {
	if db == nil || db.DB == nil || !db.sqlSchemaValidationOnly || db.adminFence.Load() != nil ||
		lease == nil || len(bucket) == 0 || len(key) == 0 ||
		len(expected) == 0 {
		return errors.New("invalid SQL authority fence")
	}
	updater, ok := lease.(database.FencedAuthorityLease)
	if !ok {
		return errors.New("MTC SQL lease cannot execute fenced transactions")
	}
	if err := lease.Health(); err != nil {
		return fmt.Errorf("MTC SQL session is unavailable: %w", err)
	}
	current, err := db.DB.Get(bucket, key)
	if err != nil || !bytes.Equal(current, expected) {
		return errors.New("MTC SQL authority generation changed before fencing")
	}
	fence := &authorityFence{
		lease: updater, bucket: bytes.Clone(bucket),
		key: bytes.Clone(key), expected: bytes.Clone(expected),
	}
	if !db.authorityFence.CompareAndSwap(nil, fence) {
		return errors.New("MTC SQL authority fence is already active")
	}
	return nil
}

func (db *DB) AuthorityFenceHealth() error {
	if db == nil {
		return errors.New("MTC SQL authority store is absent")
	}
	fence := db.authorityFence.Load()
	if fence == nil {
		return errors.New("MTC SQL authority fence is absent")
	}
	return fence.lease.Health()
}

// ReleaseSQLAuthorityFence closes only the pinned lease. It is used when an
// injected store is borrowed and CA initialization fails before ownership of
// that store is transferred to the running service.
func (db *DB) ReleaseSQLAuthorityFence() error {
	if db == nil {
		return nil
	}
	fence := db.mutationFence()
	if fence == nil {
		return nil
	}
	var result error
	fence.close.Do(func() { result = fence.lease.Close() })
	return result
}

func (db *DB) Set(bucket, key, value []byte) error {
	if db.mutationFence() == nil {
		return db.DB.Set(bucket, key, value)
	}
	tx := new(database.Tx)
	tx.Set(bucket, key, value)
	return db.Update(tx)
}

func (db *DB) Del(bucket, key []byte) error {
	if db.mutationFence() == nil {
		return db.DB.Del(bucket, key)
	}
	tx := new(database.Tx)
	tx.Del(bucket, key)
	return db.Update(tx)
}

func (db *DB) CmpAndSwap(bucket, key, oldValue, newValue []byte) (
	[]byte, bool, error,
) {
	if db.mutationFence() == nil {
		return db.DB.CmpAndSwap(bucket, key, oldValue, newValue)
	}
	tx := new(database.Tx)
	tx.Cas(bucket, key, newValue)
	operation := tx.Operations[0]
	operation.CmpValue = oldValue
	if err := db.Update(tx); err != nil {
		return nil, false, err
	}
	return operation.Result, operation.Swapped, nil
}

func (db *DB) Update(tx *database.Tx) error {
	fence := db.mutationFence()
	if fence == nil {
		return db.DB.Update(tx)
	}
	if db.adminBlocked.Load() {
		return errors.New("exclusive SQL administration session blocked")
	}
	if tx == nil || len(tx.Operations) == 0 {
		return errors.New("fenced SQL mutation is empty")
	}
	fenced := new(database.Tx)
	fenced.Cmp(fence.bucket, fence.key, fence.expected)
	fenced.Operations = append(fenced.Operations, tx.Operations...)
	if err := fence.lease.Update(fenced); err != nil {
		for _, operation := range tx.Operations {
			operation.Result = nil
			operation.Swapped = false
		}
		return err
	}
	return nil
}

// Close releases the pinned SQL lock after the service has drained and then
// closes its ordinary pool. A failed release is reported, never treated as a
// clean ownership transfer.
func (db *DB) Close() error {
	if db == nil || db.DB == nil {
		return nil
	}
	leaseErr := db.ReleaseSQLAuthorityFence()
	return errors.Join(leaseErr, db.DB.Close())
}
