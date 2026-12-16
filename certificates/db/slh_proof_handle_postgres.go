//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

const insertSLHProofHandlePostgreSQL = `
INSERT INTO slh_proof_handle_v1 (nkey, nvalue)
VALUES ($1, $2)
ON CONFLICT (nkey) DO NOTHING
RETURNING 1`

const selectSLHProofHandlePostgreSQL = `
SELECT CASE WHEN octet_length(nvalue) <= $2 THEN nvalue ELSE NULL END
FROM slh_proof_handle_v1 WHERE nkey = $1`

const consumeSLHProofHandlePostgreSQL = `
UPDATE slh_proof_handle_v1 SET nvalue = $3
WHERE nkey = $1 AND nvalue = $2
RETURNING 1`

func (store *postgreSQLSLHProofReplayStore) createHandle(ctx context.Context,
	key [sha256.Size]byte, encoded []byte, expiry time.Time,
) (bool, error) {
	if store == nil || store.connection == nil || ctx == nil ||
		ctx.Err() != nil || !expiry.After(time.Now()) {
		return false, errors.New("SLH proof PostgreSQL handle store is unavailable")
	}
	var inserted int
	err := store.connection.QueryRowContext(ctx,
		insertSLHProofHandlePostgreSQL, key[:], encoded).Scan(&inserted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || inserted != 1 {
		return false, errors.New("SLH proof PostgreSQL handle store is unavailable")
	}
	return true, nil
}

func (store *postgreSQLSLHProofReplayStore) lookupHandle(ctx context.Context,
	key [sha256.Size]byte, maxBytes int64,
) ([]byte, error) {
	if store == nil || store.connection == nil || ctx == nil ||
		ctx.Err() != nil || maxBytes <= 0 {
		return nil, errors.New("SLH proof PostgreSQL handle store is unavailable")
	}
	var encoded []byte
	err := store.connection.QueryRowContext(ctx,
		selectSLHProofHandlePostgreSQL, key[:], maxBytes).Scan(&encoded)
	if err != nil || len(encoded) == 0 {
		return nil, errors.New("SLH proof PostgreSQL handle is unavailable")
	}
	return encoded, nil
}

func (store *postgreSQLSLHProofReplayStore) consumeHandle(ctx context.Context,
	key [sha256.Size]byte, encoded []byte,
) (bool, error) {
	if store == nil || store.connection == nil || ctx == nil || ctx.Err() != nil {
		return false, errors.New("SLH proof PostgreSQL handle store is unavailable")
	}
	var updated int
	err := store.connection.QueryRowContext(ctx,
		consumeSLHProofHandlePostgreSQL, key[:], encoded, []byte{1}).Scan(&updated)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || updated != 1 {
		return false, errors.New("SLH proof PostgreSQL handle store is unavailable")
	}
	return true, nil
}

var _ slhProofPostgreSQLHandleStore = (*postgreSQLSLHProofReplayStore)(nil)
