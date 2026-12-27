// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"

	"github.com/smallstep/nosql/database"
)

// UpdateContext adapts the existing storage hooks for isolated unit tests.
// It does not model transactions, cancellation races or durable atomicity;
// those contracts must be tested with real stores.
func (m *MockNoSQLDB) UpdateContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareContextUpdate(ctx, tx); err != nil {
		return err
	}
	defer func() { err = database.FinishContextUpdate(ctx, tx, err) }()
	if len(tx.Operations) == 1 && tx.Operations[0].Cmd == database.CmpAndSwap {
		op := tx.Operations[0]
		op.Result, op.Swapped, err = m.CmpAndSwap(op.Bucket, op.Key, op.CmpValue, op.Value)
		return err
	}
	return m.Update(tx)
}

// GetBoundedContext adapts the legacy hooks for isolated unit tests only.
// Real driver tests establish cancellation and pre-copy bounds.
func (m *MockNoSQLDB) GetBoundedContext(ctx context.Context, bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if err := database.ValidateContextBoundedGet(ctx, key, maxValueBytes); err != nil {
		return nil, err
	}
	value, err := m.GetBounded(bucket, key, maxValueBytes)
	return database.FinishContextRead(ctx, value, err)
}

// ListContext adapts legacy unit-test hooks only. Real-store tests establish
// list cancellation, ownership and driver error behavior.
func (m *MockNoSQLDB) ListContext(ctx context.Context, bucket []byte) ([]*database.Entry, error) {
	if err := database.ValidateContextList(ctx); err != nil {
		return nil, err
	}
	entries, err := m.List(bucket)
	return database.FinishContextList(ctx, entries, err)
}

// GetContext adapts legacy hooks for isolated unit tests only. Real stores
// establish the cancellation, ownership and absence contracts.
func (m *MockNoSQLDB) GetContext(ctx context.Context, bucket, key []byte) ([]byte, error) {
	if err := database.ValidateContextGet(ctx); err != nil {
		return nil, err
	}
	value, err := m.Get(bucket, key)
	return database.FinishContextRead(ctx, value, err)
}
