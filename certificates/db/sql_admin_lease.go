// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"errors"

	"github.com/smallstep/nosql/database"
)

// mutationFence selects the physical session on which a write must commit.
// Only the MTC fence authorizes MTC-specific capabilities and continuity.
func (db *DB) mutationFence() *authorityFence {
	if fence := db.adminFence.Load(); fence != nil {
		return fence
	}
	return db.authorityFence.Load()
}

// AcquireSQLAdminLease pins a standalone authority to one physical session.
// Called only during initialization on a private, unshared service handle.
// The exact role is checked here and in each fenced storage transaction.
func (db *DB) AcquireSQLAdminLease(identity, bucket, key, expected []byte) error {
	if db == nil || !db.SQLSchemaValidationOnly() || db.mutationFence() != nil ||
		len(identity) == 0 || len(bucket) == 0 || len(key) == 0 || len(expected) == 0 || len(expected) > 4096 {
		return errors.New("invalid exclusive SQL administration store")
	}
	provider, ok := db.DB.(interface {
		AcquireAuthorityLease([]byte) (database.AuthorityLease, error)
	})
	if !ok {
		return errors.New("administration lease is unsupported")
	}
	lease, err := provider.AcquireAuthorityLease(append([]byte("bigfoot-admin-v1\x00"), identity...))
	if err != nil {
		return errors.New("exclusive SQL administration session unavailable")
	}
	updater, ok := lease.(database.FencedAuthorityLease)
	current, err := db.GetBounded(bucket, key, 4096)
	if !ok || err != nil || !bytes.Equal(current, expected) || lease.Health() != nil {
		return errors.Join(errors.New("cannot verify exclusive SQL administration role"), lease.Close())
	}
	fence := &authorityFence{
		lease:    updater,
		bucket:   bytes.Clone(bucket),
		key:      bytes.Clone(key),
		expected: bytes.Clone(expected),
	}
	if !db.adminFence.CompareAndSwap(nil, fence) {
		return errors.Join(errors.New("SQL administration session already installed"), lease.Close())
	}
	return nil
}

// ExclusiveSQLAdmin reports the installed coordination mode. A session
// failure must never silently switch policy checks back to shared mode.
func (db *DB) ExclusiveSQLAdmin() bool {
	return db != nil && db.adminFence.Load() != nil
}

// BlockSQLAdmin prevents further use of unconfirmed cached authorizations.
// The lease remains held until shutdown. A restart rebuilds the caches.
func (db *DB) BlockSQLAdmin() {
	if db.ExclusiveSQLAdmin() {
		db.adminBlocked.Store(true)
	}
}

// SQLAdminLeaseHealth never recovers a lost session on a new connection.
// Starting a new owner requires reloading all administrative resources.
func (db *DB) SQLAdminLeaseHealth() error {
	if !db.ExclusiveSQLAdmin() || db.adminBlocked.Load() {
		return errors.New("exclusive SQL administration session absent")
	}
	if db.adminFence.Load().lease.Health() != nil || db.adminBlocked.Load() {
		db.BlockSQLAdmin()
		return errors.New("exclusive SQL administration session unavailable")
	}
	return nil
}
