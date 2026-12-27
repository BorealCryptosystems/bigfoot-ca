//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/smallstep/nosql/database"
)

func (store *mySQLSLHProofStore) createHandle(ctx context.Context,
	key [sha256.Size]byte, encoded []byte, expiry time.Time,
) (bool, error) {
	if store == nil || store.records == nil || store.closed.Load() || ctx == nil ||
		ctx.Err() != nil || !expiry.After(time.Now()) ||
		len(encoded) == 0 || len(encoded) > maxSLHProofStoredValueBytes {
		return false, errors.New("SLH proof MySQL handle request is invalid")
	}
	deadline := time.Now().Add(database.DefaultSQLOperationTimeout)
	if expiry.Before(deadline) {
		deadline = expiry
	}
	queryCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	changed, err := store.records.InsertIfAbsentContext(queryCtx, slhProofHandleTable, key[:], encoded)
	if err != nil {
		return store.handleReadbackMatches(key, encoded), err
	}
	if changed {
		return slhProofHandleStillValid(expiry)
	}
	return false, nil
}

func slhProofHandleStillValid(expiry time.Time) (bool, error) {
	if !time.Now().Before(expiry) {
		return false, errors.New("SLH proof handle expired before creation completed")
	}
	return true, nil
}

func (store *mySQLSLHProofStore) lookupHandle(ctx context.Context,
	key [sha256.Size]byte, maxBytes int64,
) ([]byte, error) {
	if store == nil || store.records == nil || store.closed.Load() || ctx == nil ||
		ctx.Err() != nil || maxBytes <= 0 {
		return nil, errors.New("SLH proof MySQL handle lookup is invalid")
	}
	if maxBytes > maxSLHProofStoredValueBytes {
		maxBytes = maxSLHProofStoredValueBytes
	}
	queryCtx, cancel := context.WithTimeout(ctx,
		database.DefaultSQLOperationTimeout)
	defer cancel()
	encoded, err := store.records.GetBoundedContext(queryCtx, slhProofHandleTable, key[:], int(maxBytes))
	if err != nil {
		return nil, err
	}
	if len(encoded) == 0 {
		return nil, errors.New("SLH proof MySQL handle is unavailable")
	}
	return encoded, nil
}

func (store *mySQLSLHProofStore) consumeHandle(ctx context.Context,
	key [sha256.Size]byte, encoded []byte,
) (bool, error) {
	if store == nil || store.records == nil || store.closed.Load() || ctx == nil ||
		ctx.Err() != nil || len(encoded) == 0 ||
		len(encoded) > maxSLHProofStoredValueBytes {
		return false, errors.New("SLH proof MySQL handle consumption is invalid")
	}
	consumed := make([]byte, 1+slhProofMySQLClaimBytes)
	consumed[0] = 1
	if _, err := rand.Read(consumed[1:]); err != nil {
		return false, errors.New("SLH proof handle randomness is unavailable")
	}
	queryCtx, cancel := context.WithTimeout(ctx,
		database.DefaultSQLOperationTimeout)
	defer cancel()
	changed, err := store.records.ReplaceIfEqualContext(queryCtx, slhProofHandleTable, key[:], encoded, consumed)
	if err != nil {
		return store.handleReadbackMatches(key, consumed), err
	}
	return changed, nil
}

func (store *mySQLSLHProofStore) handleReadbackMatches(
	key [sha256.Size]byte, expected []byte,
) bool {
	ctx, cancel := context.WithTimeout(context.Background(),
		database.DefaultSQLOperationTimeout)
	defer cancel()
	actual, err := store.records.GetBoundedContext(ctx, slhProofHandleTable, key[:], maxSLHProofStoredValueBytes)
	return err == nil && bytes.Equal(actual, expected)
}

var _ slhProofSQLHandleStore = (*mySQLSLHProofStore)(nil)
