//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"github.com/smallstep/nosql/database"
)

const insertSLHProofReplayMySQL = `
INSERT INTO slh_proof_replay_v1 (nkey, nvalue)
VALUES (?, ?)
ON DUPLICATE KEY UPDATE nvalue = nvalue`
const selectSLHProofReplayMySQL = `
SELECT CASE WHEN OCTET_LENGTH(nvalue) <= ? THEN nvalue ELSE NULL END
FROM slh_proof_replay_v1 WHERE nkey = ?`
const selectSLHProofMySQLLeaf = `
SELECT CASE WHEN OCTET_LENGTH(nvalue) <= ? THEN nvalue ELSE NULL END
FROM slh_proof_certificate_v1 WHERE nkey = ?`
const selectSLHProofMySQLPaths = `
SELECT nkey,
       CASE WHEN OCTET_LENGTH(nvalue) <= ? THEN nvalue ELSE NULL END
FROM slh_proof_certificate_path_v1
WHERE nkey >= ? AND nkey <= ?
ORDER BY nkey LIMIT ?`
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

// Each proposed MySQL value contains a fresh claim. After an ambiguous
// result only that exact claim proves this writer succeeded. A normal
// duplicate never enters the readback path.
func (db *DB) proofChanged(result sql.Result, err error, key [32]byte, claim []byte, lookup string) (bool, error) {
	if err == nil {
		changed, e := result.RowsAffected()
		if e == nil {
			switch changed {
			case 0:
				return false, nil
			case 1:
				return true, nil
			default:
				return false, errors.New("invalid MySQL proof write result")
			}
		}
	}
	ctx, cancel := db.operationContext()
	defer cancel()
	var actual []byte
	if err := db.db.QueryRowContext(ctx, lookup, len(claim), key[:]).Scan(&actual); err != nil || !bytes.Equal(claim, actual) {
		return false, errors.New("uncertain MySQL proof write")
	}
	return true, nil
}

func (db *DB) InsertProofReplay(ctx context.Context, key [32]byte, value []byte) (bool, error) {
	if ctx == nil || len(value) == 0 {
		return false, errors.New("invalid proof write")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	result, err := db.db.ExecContext(ctx, insertSLHProofReplayMySQL, key[:], value)
	return db.proofChanged(result, err, key, value, selectSLHProofReplayMySQL)
}

func (db *DB) InsertProofHandle(ctx context.Context, key [32]byte, value []byte) (bool, error) {
	if ctx == nil || len(value) == 0 {
		return false, errors.New("invalid proof write")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	result, err := db.db.ExecContext(ctx, insertSLHProofHandleMySQL, key[:], value)
	return db.proofChanged(result, err, key, value, selectSLHProofHandleMySQL)
}

func (db *DB) ConsumeProofHandle(ctx context.Context, key [32]byte, expected, value []byte) (bool, error) {
	if ctx == nil || len(value) == 0 || len(expected) == 0 {
		return false, errors.New("invalid proof write")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	result, err := db.db.ExecContext(ctx, consumeSLHProofHandleMySQL, value, key[:], expected)
	return db.proofChanged(result, err, key, value, selectSLHProofHandleMySQL)
}

func (db *DB) ReadProofHandle(ctx context.Context, key [32]byte, limit int64) ([]byte, error) {
	if ctx == nil || limit <= 0 {
		return nil, errors.New("invalid proof read")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	var value []byte
	err := db.db.QueryRowContext(ctx, selectSLHProofHandleMySQL, limit, key[:]).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, database.ErrNotFound
	}
	if err != nil || len(value) == 0 || int64(len(value)) > limit {
		return nil, errors.New("proof record unavailable or too large")
	}
	return value, nil
}

func (db *DB) ReadProofLeaf(ctx context.Context, key [32]byte, limit int64) ([]byte, error) {
	if ctx == nil || limit <= 0 {
		return nil, errors.New("invalid proof read")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	var value []byte
	err := db.db.QueryRowContext(ctx, selectSLHProofMySQLLeaf, limit, key[:]).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, database.ErrNotFound
	}
	if err != nil || len(value) == 0 || int64(len(value)) > limit {
		return nil, errors.New("proof record unavailable or too large")
	}
	return value, nil
}

func (db *DB) VisitProofPaths(ctx context.Context, key [32]byte, limit, rows int64, visit func([]byte, []byte) error) error {
	if ctx == nil || limit <= 0 || rows <= 0 || visit == nil {
		return errors.New("invalid proof path bounds")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()

	var first, last [64]byte
	copy(first[:], key[:])
	copy(last[:], key[:])
	for i := len(key); i < len(last); i++ {
		last[i] = 0xff
	}
	result, err := db.db.QueryContext(ctx, selectSLHProofMySQLPaths, limit, first[:], last[:], rows)

	if err != nil {
		return errors.New("proof path query unavailable")
	}
	defer result.Close()
	for result.Next() {
		var k, v []byte
		if err := result.Scan(&k, &v); err != nil || len(v) == 0 || int64(len(v)) > limit {
			return errors.New("invalid proof path row")
		}
		if err := visit(k, v); err != nil {
			return err
		}
	}
	if err := result.Err(); err != nil {
		return errors.New("proof path query failed")
	}
	return result.Close()
}

var _ database.ProofRecords = (*DB)(nil)
