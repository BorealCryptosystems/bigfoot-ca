// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

// AuthorityLease holds one SQL session lock for an entire MTC authority.
// Health must establish that the original server-side session still exists;
// a reconnected pool session cannot inherit this authority.
type AuthorityLease interface {
	Health() error
	Close() error
}

// FencedAuthorityLease executes an authority mutation on the same pinned SQL
// session that owns the lock. Implementations must not retry on a pool
// connection after that session is lost.
type FencedAuthorityLease interface {
	AuthorityLease
	Update(*Tx) error
}
