// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

func (store *sharedSLHProofStore) createHandle(ctx context.Context,
	key [sha256.Size]byte, encoded []byte, expiry time.Time,
) (bool, error) {
	if store == nil || store.records == nil || store.closed.Load() || ctx == nil ||
		ctx.Err() != nil || !expiry.After(time.Now()) || len(encoded) == 0 || len(encoded) > maxSLHProofStoredValueBytes {
		return false, errors.New("SLH proof shared nosql handle store is unavailable")
	}
	query, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	inserted, err := store.records.InsertObservedContext(query, slhProofHandleTable, key[:], encoded)
	if err != nil {
		return inserted, err
	}
	if inserted && !time.Now().Before(expiry) {
		return false, errors.New("SLH proof handle expired before creation completed")
	}
	return inserted, nil
}

func (store *sharedSLHProofStore) lookupHandle(ctx context.Context,
	key [sha256.Size]byte, maxBytes int64,
) ([]byte, error) {
	if store == nil || store.records == nil || store.closed.Load() || ctx == nil ||
		ctx.Err() != nil || maxBytes <= 0 {
		return nil, errors.New("SLH proof shared nosql handle store is unavailable")
	}
	limit := int64(maxSLHProofStoredValueBytes)
	if maxBytes < limit {
		limit = maxBytes
	}
	encoded, err := store.records.GetObservedContext(ctx, slhProofHandleTable, key[:], int(limit))
	if err != nil {
		return nil, err
	}
	if len(encoded) == 0 {
		return nil, errors.New("SLH proof handle is unavailable")
	}
	return encoded, nil
}

func (store *sharedSLHProofStore) consumeHandle(ctx context.Context,
	key [sha256.Size]byte, encoded []byte,
) (bool, error) {
	if store == nil || store.records == nil || store.closed.Load() || ctx == nil || ctx.Err() != nil || len(encoded) == 0 || len(encoded) > maxSLHProofStoredValueBytes {
		return false, errors.New("SLH proof shared nosql handle store is unavailable")
	}
	return store.records.ReplaceClaimedContext(ctx, slhProofHandleTable, key[:], encoded, []byte{1})
}

var _ slhProofSQLHandleStore = (*sharedSLHProofStore)(nil)
