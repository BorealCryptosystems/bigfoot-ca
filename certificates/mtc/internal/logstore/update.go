// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore

import (
	"bytes"
	"context"
	"reflect"

	"github.com/smallstep/nosql/database"
)

func (s *DB) Set(table, key, value []byte) error {
	tx := new(database.Tx)
	tx.Set(table, key, value)
	return s.Update(tx)
}

func (s *DB) Del(table, key []byte) error {
	tx := new(database.Tx)
	tx.Del(table, key)
	return s.Update(tx)
}

func (s *DB) CmpAndSwap(table, key, oldValue, newValue []byte) ([]byte, bool, error) {
	entry := &database.TxEntry{
		Bucket: table, Key: key, CmpValue: oldValue, Value: newValue, Cmd: database.CmpAndSwap,
	}
	err := s.Update(&database.Tx{Operations: []*database.TxEntry{entry}})
	return entry.Result, entry.Swapped, err
}

func (s *DB) Update(tx *database.Tx) error {
	return s.UpdateContext(context.Background(), tx)
}

// UpdateContext preserves one owner transaction and its cancellation contract.
// Shared comparisons and scoped writes commit together. Failed updates expose
// no provisional outputs and are never repeated by this view.
func (s *DB) UpdateContext(ctx context.Context, tx *database.Tx) error {
	return UpdateTogether(ctx, ScopedUpdate{Scope: s, Transaction: tx})
}

// ScopedUpdate associates logical operations with one journal's view.
// The caller owns the transaction and must not change it during the update.
type ScopedUpdate struct {
	Scope       *DB
	Transaction *database.Tx
}

// UpdateTogether commits operations for several logs in one transaction on
// their existing physical owner. This permits a rotation to compare the old
// head, create the next genesis and change a shared catalog atomically.
// Different owner objects, duplicate transaction objects and undeclared
// tables are refused before any write. No connection, retry or process
// coordination is added. Result fields are exposed only after success.
func UpdateTogether(ctx context.Context, parts ...ScopedUpdate) error {
	if len(parts) == 0 {
		return ErrScope
	}
	var owner boundedStore
	seen := make(map[*database.Tx]bool, len(parts))
	mapped := new(database.Tx)
	var originals []*database.TxEntry
	for _, part := range parts {
		if err := database.PrepareContextUpdateWithTime(ctx, part.Transaction); err != nil {
			return err
		}
		if part.Scope == nil || part.Scope.store == nil || seen[part.Transaction] {
			return ErrScope
		}
		seen[part.Transaction] = true
		store := part.Scope.store
		if owner == nil {
			owner = store
		} else if !reflect.ValueOf(owner).Comparable() ||
			!reflect.ValueOf(store).Comparable() || owner != store {
			return ErrScope
		}
		for _, original := range part.Transaction.Operations {
			entry := *original
			switch entry.Cmd {
			case database.BeforeServerTime, database.AtOrAfterServerTime, database.ServerTimeWindow:
				// Only the underlying driver can satisfy clock predicates.
			default:
				physical, err := part.Scope.key(entry.Bucket, entry.Key)
				if err != nil {
					return err
				}
				entry.Bucket = bytes.Clone(entry.Bucket)
				entry.Key = physical
			}
			mapped.Operations = append(mapped.Operations, &entry)
			originals = append(originals, original)
		}
	}
	if err := owner.UpdateContext(ctx, mapped); err != nil {
		return err
	}
	for i, entry := range mapped.Operations {
		originals[i].Result = entry.Result
		originals[i].Swapped = entry.Swapped
	}
	return nil
}
