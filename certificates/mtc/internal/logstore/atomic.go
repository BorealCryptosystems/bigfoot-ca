// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"

	"github.com/smallstep/nosql/database"
)

// Atomic borrows an already owned transaction store. Per-log keys use the
// same disposition as DB. The owner creates tables and publishes the immutable
// layout; views cannot create schemas or close the underlying handle.
type Atomic struct {
	owner  database.AtomicStore
	prefix [prefixBytes]byte
	tables map[string]bool
}

func newAtomic(owner database.AtomicStore, number uint16, perLog, shared [][]byte) (*Atomic, error) {
	if owner == nil || number == 0 || len(perLog) == 0 {
		return nil, ErrScope
	}
	value := reflect.ValueOf(owner)
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return nil, ErrScope
	}
	s := &Atomic{
		owner:  owner,
		tables: make(map[string]bool),
	}
	s.prefix[0] = 1
	binary.BigEndian.PutUint16(s.prefix[1:], number)
	for index, group := range [][][]byte{perLog, shared} {
		for _, table := range group {
			if !validAtomicTable(table) || bytes.Equal(table, layoutTable) {
				return nil, ErrScope
			}
			if _, found := s.tables[string(table)]; found {
				return nil, ErrScope
			}
			s.tables[string(table)] = index == 0
		}
	}
	return s, nil
}

// OpenAtomic checks a persisted multi-log layout without creating or migrating
// records. It does not grant permission to append or change the owner's role.
func OpenAtomic(ctx context.Context, owner database.AtomicStore, layout Layout,
	number uint16, perLog, shared [][]byte,
) (*Atomic, error) {
	if ctx == nil {
		return nil, ErrScope
	}
	encoded, err := layout.encode()
	if err != nil || number < layout.First || number > layout.Last {
		return nil, ErrScope
	}
	s, err := newAtomic(owner, number, perLog, shared)
	if err != nil {
		return nil, err
	}
	err = owner.View(ctx, database.TransactionLimits{
		MaxKeyBytes:   len(layoutKey),
		MaxValueBytes: len(encoded),
	}, func(tx database.ReadTransaction) error {
		actual, err := tx.Get(layoutTable, layoutKey)
		if err != nil {
			return err
		}
		if !bytes.Equal(actual, encoded) {
			return ErrScope
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// InitializeAtomicLayout is called inside the owner's offline initialization
// transaction, before role and genesis are published in that same transaction.
// All declared tables must be empty. The caller must propagate any error.
func InitializeAtomicLayout(tx database.WriteTransaction, layout Layout,
	perLog, shared [][]byte,
) error {
	if tx == nil || len(perLog) == 0 {
		return ErrScope
	}
	encoded, err := layout.encode()
	if err != nil {
		return err
	}
	seen := map[string]bool{string(layoutTable): true}
	tables := [][]byte{layoutTable}
	for _, group := range [][][]byte{perLog, shared} {
		for _, table := range group {
			if !validAtomicTable(table) || seen[string(table)] {
				return ErrScope
			}
			seen[string(table)] = true
			tables = append(tables, bytes.Clone(table))
		}
	}
	for _, table := range tables {
		if err := tx.CreateTable(table); err != nil {
			return err
		}
		occupied := false
		if err := tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
			occupied = true
			return false, nil
		}); err != nil {
			return err
		}
		if occupied {
			return ErrScope
		}
	}
	return tx.Set(layoutTable, layoutKey, encoded)
}

func (*Atomic) Close() error { return nil }

// AtomicStore table names are bounded byte strings. In particular, existing
// local journal tables contain hyphens. Conditional DB operations use a
// different SQL-compatible identifier contract; it must not be imposed here.
// Names are still explicitly selected by the owner and checked on every call.
func validAtomicTable(table []byte) bool {
	return len(table) > 0 && len(table) <= 255
}

func (s *Atomic) transaction(ctx context.Context, limits database.TransactionLimits,
	action func(*atomicTransaction) error, writable bool,
) error {
	if s == nil || s.owner == nil || ctx == nil || action == nil ||
		limits.Validate() != nil || limits.MaxKeyBytes > maxLogicalKeyBytes {
		return ErrScope
	}
	physical := limits
	physical.MaxKeyBytes += prefixBytes
	call := func(read database.ReadTransaction, write database.WriteTransaction) error {
		tx := &atomicTransaction{
			scope:  s,
			read:   read,
			write:  write,
			limits: limits,
			active: true,
		}
		defer func() { tx.active = false }()
		err := action(tx)
		return errors.Join(err, tx.err)
	}
	if writable {
		return s.owner.Modify(ctx, physical, func(tx database.WriteTransaction) error {
			return call(tx, tx)
		})
	}
	return s.owner.View(ctx, physical, func(tx database.ReadTransaction) error {
		return call(tx, nil)
	})
}

func (s *Atomic) View(ctx context.Context, limits database.TransactionLimits,
	action func(database.ReadTransaction) error,
) error {
	if action == nil {
		return ErrScope
	}
	return s.transaction(ctx, limits, func(tx *atomicTransaction) error {
		return action(tx)
	}, false)
}

func (s *Atomic) Modify(ctx context.Context, limits database.TransactionLimits,
	action func(database.WriteTransaction) error,
) error {
	if action == nil {
		return ErrScope
	}
	return s.transaction(ctx, limits, func(tx *atomicTransaction) error {
		return action(tx)
	}, true)
}
