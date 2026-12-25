//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"database/sql"
	"errors"

	"github.com/smallstep/nosql/database"
)

const insertSLHProofReplayPostgreSQL = `
INSERT INTO slh_proof_replay_v1 (nkey, nvalue)
VALUES ($1, $2)
ON CONFLICT (nkey) DO NOTHING
RETURNING 1`
const selectSLHProofPostgreSQLPaths = `
SELECT nkey,
       CASE WHEN octet_length(nvalue) <= $2 THEN nvalue ELSE NULL END
FROM slh_proof_certificate_path_v1
WHERE substring(nkey from 1 for 32) = $1
ORDER BY nkey
LIMIT $3`
const selectSLHProofPostgreSQLLeaf = `
SELECT CASE WHEN octet_length(nvalue) <= $2 THEN nvalue ELSE NULL END
FROM slh_proof_certificate_v1 WHERE nkey = $1`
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

// ProofSchemaReadOnly reports whether this adapter can serve runtime proofs.
func (db *DB) ProofSchemaReadOnly() bool {
	return db != nil && db.db != nil && db.schemaValidationOnly
}

// ValidateProofPathIndex never creates an index. Only offline initialization
// is allowed to prepare this schema.
func (db *DB) ValidateProofPathIndex() error {
	if !db.ProofSchemaReadOnly() {
		return errors.New("PostgreSQL proof service requires schema validation only")
	}
	ctx, cancel := db.operationContext()
	defer cancel()
	var exists bool
	err := db.db.QueryRowContext(ctx, `SELECT EXISTS (
    SELECT 1 FROM pg_indexes WHERE schemaname = current_schema()
    AND tablename = 'slh_proof_certificate_path_v1'
    AND indexname = 'slh_proof_certificate_path_thumb_v1_idx')`).Scan(&exists)
	if err != nil || !exists {
		return errors.New("PostgreSQL proof index unavailable")
	}
	return nil
}

func proofChanged(row *sql.Row) (bool, error) {
	var changed int
	err := row.Scan(&changed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || changed != 1 {
		return false, errors.New("PostgreSQL proof write unavailable")
	}
	return true, nil
}

func (db *DB) InsertProofReplay(ctx context.Context, key [32]byte, value []byte) (bool, error) {
	if ctx == nil || len(value) == 0 {
		return false, errors.New("invalid proof write")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	return proofChanged(db.db.QueryRowContext(ctx, insertSLHProofReplayPostgreSQL, key[:], value))
}

func (db *DB) InsertProofHandle(ctx context.Context, key [32]byte, value []byte) (bool, error) {
	if ctx == nil || len(value) == 0 {
		return false, errors.New("invalid proof write")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	return proofChanged(db.db.QueryRowContext(ctx, insertSLHProofHandlePostgreSQL, key[:], value))
}

func (db *DB) ConsumeProofHandle(ctx context.Context, key [32]byte, expected, value []byte) (bool, error) {
	if ctx == nil || len(value) == 0 || len(expected) == 0 {
		return false, errors.New("invalid proof write")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	return proofChanged(db.db.QueryRowContext(ctx, consumeSLHProofHandlePostgreSQL, key[:], expected, value))
}

func (db *DB) ReadProofHandle(ctx context.Context, key [32]byte, limit int64) ([]byte, error) {
	if ctx == nil || limit <= 0 {
		return nil, errors.New("invalid proof read")
	}
	ctx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	var value []byte
	err := db.db.QueryRowContext(ctx, selectSLHProofHandlePostgreSQL, key[:], limit).Scan(&value)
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
	err := db.db.QueryRowContext(ctx, selectSLHProofPostgreSQLLeaf, key[:], limit).Scan(&value)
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
	result, err := db.db.QueryContext(ctx, selectSLHProofPostgreSQLPaths, key[:], limit, rows)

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
