// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore

import (
	"bytes"
	"context"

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
	if err := database.PrepareContextUpdateWithTime(ctx, tx); err != nil {
		return err
	}
	if s == nil || s.store == nil {
		return ErrScope
	}
	mapped := &database.Tx{Operations: make([]*database.TxEntry, 0, len(tx.Operations))}
	for _, original := range tx.Operations {
		entry := *original
		switch entry.Cmd {
		case database.BeforeServerTime, database.AtOrAfterServerTime, database.ServerTimeWindow:
			// Only the underlying driver can satisfy its clock predicates.
		default:
			physical, err := s.key(entry.Bucket, entry.Key)
			if err != nil {
				return err
			}
			entry.Bucket = bytes.Clone(entry.Bucket)
			entry.Key = physical
		}
		mapped.Operations = append(mapped.Operations, &entry)
	}
	if err := s.store.UpdateContext(ctx, mapped); err != nil {
		return err
	}
	for i, entry := range mapped.Operations {
		tx.Operations[i].Result = entry.Result
		tx.Operations[i].Swapped = entry.Swapped
	}
	return nil
}
