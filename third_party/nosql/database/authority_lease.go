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
