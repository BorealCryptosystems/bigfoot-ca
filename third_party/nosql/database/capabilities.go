// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

// TransactionScope describes the existing ownership boundary enforced by a
// driver. It does not acquire a lock or add coordination between processes.
type TransactionScope uint8

const (
	UnavailableTransactions TransactionScope = iota
	// ExclusiveFileTransactions describes a local file/directory whose writer
	// ownership is enforced when the driver opens it.
	ExclusiveFileTransactions
	// SharedTransactions describes a store whose transactions can coordinate
	// independently opened client handles.
	SharedTransactions
	// EphemeralTransactions has atomic local operations but no durable state.
	EphemeralTransactions
)

// DurableStore provides bounded reads and the scope of its native atomic
// transactions. A caller must still check each operation's error; this
// capability is neither an authorization nor a health check. The historical
// interface name does not imply durability: callers requiring durable state
// must exclude EphemeralTransactions.
type DurableStore interface {
	DB
	GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error)
	TransactionScope() TransactionScope
}

// ScopeOf refuses unknown drivers and omitted build variants. Drivers must
// return UnavailableTransactions for a nil receiver.
func ScopeOf(store DB) TransactionScope {
	capable, ok := store.(DurableStore)
	if !ok {
		return UnavailableTransactions
	}
	scope := capable.TransactionScope()
	switch scope {
	case ExclusiveFileTransactions, SharedTransactions, EphemeralTransactions:
		return scope
	default:
		return UnavailableTransactions
	}
}

// ValueCapacity checks that a store can preserve the requested bytes.
// migrate only allows schema preparation on a handle authorized for DDL;
// runtime validation must not mutate a schema.
type ValueCapacity interface {
	EnsureValueCapacity(bucket []byte, requiredBytes int, migrate bool) error
	VerifyValueTransportCapacity(maxValueBytes int) error
}
