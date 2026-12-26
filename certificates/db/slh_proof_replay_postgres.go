//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/smallstep/nosql/postgresql"
)

const insertSLHProofReplayPostgreSQL = `
INSERT INTO slh_proof_replay_v1 (nkey, nvalue)
VALUES ($1, $2)
ON CONFLICT (nkey) DO NOTHING
RETURNING 1`

// postgreSQLSLHProofReplayStore uses a separate SQL connection pool because
// the nosql PostgreSQL driver does not expose its pool. It connects to the
// same configured database and must be closed when the authority stops.
type postgreSQLSLHProofReplayStore struct {
	database   *DB
	connection *sql.DB
	closeOnce  sync.Once
	closeErr   error
}

// NewPostgreSQLSLHProofReplayStore qualifies a real PostgreSQL driver and
// creates the proof replay table before serving proofs. The DSN and database
// override must be the same values passed to db.New. This function never logs them.
func NewPostgreSQLSLHProofReplayStore(database *DB, driver, dataSource,
	databaseName string,
) (*postgreSQLSLHProofReplayStore, error) {
	if database == nil || database.DB == nil || driver != "postgresql" ||
		dataSource == "" {
		return nil, errors.New("SLH proof PostgreSQL backend is not qualified")
	}
	if _, ok := database.DB.(*postgresql.DB); !ok {
		return nil, errors.New("SLH proof PostgreSQL driver does not match")
	}
	config, err := pgx.ParseConfig(dataSource)
	if err != nil {
		return nil, errors.New("SLH proof PostgreSQL connection is invalid")
	}
	if databaseName != "" {
		config.Database = databaseName
	}
	if config.Database == "" {
		return nil, errors.New("SLH proof PostgreSQL database is absent")
	}
	if err := database.CreateTable(slhProofReplayTable); err != nil {
		return nil, errors.New("SLH proof PostgreSQL replay table is unavailable")
	}
	return &postgreSQLSLHProofReplayStore{
		database:   database,
		connection: stdlib.OpenDB(*config),
	}, nil
}

// ReserveSLHProof inserts a jti once across all CA instances sharing the
// logical authority and PostgreSQL database. An ambiguous database failure
// refuses the operation; retrying the same jti cannot create a second row.
func (store *postgreSQLSLHProofReplayStore) ReserveSLHProof(
	authorityID, subject, jti, compact string, expires time.Time,
) (bool, error) {
	if store == nil || store.connection == nil || authorityID == "" ||
		subject == "" || jti == "" || compact == "" ||
		!expires.After(time.Now()) {
		return false, errors.New("SLH proof replay reservation is invalid")
	}
	var keyMaterial []byte
	for _, field := range []string{"bigfoot-ca/slh-proof-v1", authorityID, jti} {
		keyMaterial = binary.BigEndian.AppendUint64(keyMaterial, uint64(len(field)))
		keyMaterial = append(keyMaterial, field...)
	}
	keyDigest := sha256.Sum256(keyMaterial)
	tokenDigest := sha256.Sum256([]byte(compact))
	value := make([]byte, 8+sha256.Size)
	binary.BigEndian.PutUint64(value[:8], uint64(expires.Unix()))
	copy(value[8:], tokenDigest[:])

	// The proof expiry is a concrete upper bound on useful DB work. The
	// application never reports a timeout as a successful reservation.
	ctx, cancel := context.WithDeadline(context.Background(), expires)
	defer cancel()
	var inserted int
	err := store.connection.QueryRowContext(ctx,
		insertSLHProofReplayPostgreSQL, keyDigest[:], value).Scan(&inserted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || inserted != 1 {
		return false, errors.New("SLH proof PostgreSQL replay store is unavailable")
	}
	return true, nil
}

// Close releases the dedicated SQL pool. It is safe to call more than once.
func (store *postgreSQLSLHProofReplayStore) Close() error {
	if store == nil || store.connection == nil {
		return nil
	}
	store.closeOnce.Do(func() {
		store.closeErr = store.connection.Close()
	})
	return store.closeErr
}
