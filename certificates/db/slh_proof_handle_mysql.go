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

const insertSLHProofHandleMySQL = `
INSERT INTO slh_proof_handle_v1 (nkey, nvalue)
VALUES (?, ?)
ON DUPLICATE KEY UPDATE nvalue = nvalue`

const selectSLHProofHandleMySQL = `
SELECT CASE WHEN OCTET_LENGTH(nvalue) <= ? THEN nvalue ELSE NULL END
FROM slh_proof_handle_v1 WHERE nkey = ?`

const consumeSLHProofHandleMySQL = `
UPDATE slh_proof_handle_v1 SET nvalue = ?
WHERE nkey = ? AND nvalue = ?`

func (store *mySQLSLHProofStore) createHandle(ctx context.Context,
	key [sha256.Size]byte, encoded []byte, expiry time.Time,
) (bool, error) {
	if store == nil || store.connection == nil || ctx == nil ||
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
	result, err := store.connection.ExecContext(queryCtx,
		insertSLHProofHandleMySQL, key[:], encoded)
	if err != nil {
		if store.handleReadbackMatches(key, encoded) {
			return slhProofHandleStillValid(expiry)
		}
		return false, errors.New("SLH proof MySQL handle store is unavailable")
	}
	changed, err := result.RowsAffected()
	if err != nil {
		if store.handleReadbackMatches(key, encoded) {
			return slhProofHandleStillValid(expiry)
		}
		return false, errors.New("SLH proof MySQL handle outcome is uncertain")
	}
	switch changed {
	case 1:
		return slhProofHandleStillValid(expiry)
	case 0:
		return false, nil
	default:
		return false, errors.New("SLH proof MySQL handle outcome is invalid")
	}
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
	if store == nil || store.connection == nil || ctx == nil ||
		ctx.Err() != nil || maxBytes <= 0 {
		return nil, errors.New("SLH proof MySQL handle lookup is invalid")
	}
	if maxBytes > maxSLHProofStoredValueBytes {
		maxBytes = maxSLHProofStoredValueBytes
	}
	queryCtx, cancel := context.WithTimeout(ctx,
		database.DefaultSQLOperationTimeout)
	defer cancel()
	var encoded []byte
	if err := store.connection.QueryRowContext(queryCtx,
		selectSLHProofHandleMySQL, maxBytes, key[:]).Scan(&encoded); err != nil ||
		len(encoded) == 0 || int64(len(encoded)) > maxBytes {
		return nil, errors.New("SLH proof MySQL handle is unavailable")
	}
	return encoded, nil
}

func (store *mySQLSLHProofStore) consumeHandle(ctx context.Context,
	key [sha256.Size]byte, encoded []byte,
) (bool, error) {
	if store == nil || store.connection == nil || ctx == nil ||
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
	result, err := store.connection.ExecContext(queryCtx,
		consumeSLHProofHandleMySQL, consumed, key[:], encoded)
	if err != nil {
		if store.handleReadbackMatches(key, consumed) {
			return true, nil
		}
		return false, errors.New("SLH proof MySQL handle consumption is uncertain")
	}
	changed, err := result.RowsAffected()
	if err != nil {
		if store.handleReadbackMatches(key, consumed) {
			return true, nil
		}
		return false, errors.New("SLH proof MySQL handle consumption is uncertain")
	}
	switch changed {
	case 1:
		return true, nil
	case 0:
		return false, nil
	default:
		return false, errors.New("SLH proof MySQL handle consumption is invalid")
	}
}

func (store *mySQLSLHProofStore) handleReadbackMatches(
	key [sha256.Size]byte, expected []byte,
) bool {
	ctx, cancel := context.WithTimeout(context.Background(),
		database.DefaultSQLOperationTimeout)
	defer cancel()
	var actual []byte
	if err := store.connection.QueryRowContext(ctx,
		selectSLHProofHandleMySQL, maxSLHProofStoredValueBytes,
		key[:]).Scan(&actual); err != nil {
		return false
	}
	return bytes.Equal(actual, expected)
}

var _ slhProofSQLHandleStore = (*mySQLSLHProofStore)(nil)
