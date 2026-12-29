// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"
)

var layoutTable = []byte("mtc_log_layout")
var layoutKey = []byte("layout")

// Layout is the immutable key disposition of one newly initialized family.
// First is always one; Last is the configured final log, inclusive. Capacity
// is the entry limit of each log, not a reservation or disk-space limit.
// The owning role separately binds CA identity, keys and restoration domain.
type Layout struct {
	First    uint16
	Last     uint16
	Capacity uint64
}

func LayoutTable() []byte { return bytes.Clone(layoutTable) }

func (layout Layout) encode() ([]byte, error) {
	if layout.First != 1 || layout.Last <= layout.First ||
		layout.Capacity == 0 || layout.Capacity > 1<<48-1 {
		return nil, ErrScope
	}
	encoded := make([]byte, 13)
	encoded[0] = 1
	binary.BigEndian.PutUint16(encoded[1:3], layout.First)
	binary.BigEndian.PutUint16(encoded[3:5], layout.Last)
	binary.BigEndian.PutUint64(encoded[5:], layout.Capacity)
	return encoded, nil
}

// AddLayoutInitialization adds the format marker to the owner's initial
// publication transaction. Tables must already exist and all per-log tables
// must be empty. The offline initializer owns the store exclusively until
// publication; this inspection does not coordinate competing processes.
// The caller publishes role, marker and genesis in one UpdateContext call.
// This function neither writes nor treats an existing marker as initialization.
func AddLayoutInitialization(ctx context.Context, tx *database.Tx,
	store database.DB, layout Layout, perLog [][]byte,
) error {
	if ctx == nil || tx == nil || len(tx.Operations) != 0 {
		return ErrScope
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	encoded, err := layout.encode()
	if err != nil {
		return err
	}
	scope, err := New(store, layout.First, perLog, [][]byte{layoutTable})
	if err != nil {
		return err
	}
	inspector, ok := store.(interface{ HasAny([]byte) (bool, error) })
	if !ok {
		return database.ErrOpNotSupported
	}
	for _, table := range append(append([][]byte(nil), perLog...), layoutTable) {
		if err := ctx.Err(); err != nil {
			return err
		}
		occupied, err := inspector.HasAny(table)
		if err != nil {
			return err
		}
		if occupied {
			return ErrScope
		}
	}
	_, err = scope.store.GetBoundedContext(ctx, layoutTable, layoutKey, len(encoded))
	if !database.IsErrNotFound(err) {
		return errors.Join(ErrScope, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tx.Cmp(layoutTable, layoutKey, nil)
	tx.Set(layoutTable, layoutKey, encoded)
	return nil
}

// Open checks the owner's persisted disposition before selecting a log.
// It does not create a marker or migrate an existing unprefixed store. The
// configured layout must match exactly, including the capacity. Missing,
// malformed and foreign markers are errors, not a single-log fallback.
func Open(ctx context.Context, store database.DB, layout Layout,
	number uint16, perLog, shared [][]byte,
) (*DB, error) {
	if ctx == nil {
		return nil, ErrScope
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	encoded, err := layout.encode()
	if err != nil || number < layout.First || number > layout.Last {
		return nil, ErrScope
	}
	for _, table := range perLog {
		if bytes.Equal(table, layoutTable) {
			return nil, ErrScope
		}
	}
	scope, err := New(store, number, perLog, shared)
	if err != nil {
		return nil, err
	}
	actual, err := scope.store.GetBoundedContext(ctx, layoutTable, layoutKey, len(encoded))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(actual, encoded) {
		return nil, ErrScope
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return scope, nil
}
