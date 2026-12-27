//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"time"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/postgresql"
)

// postgreSQLSLHProofReplayStore borrows the configured nosql handle.
// Closing this view never closes the authority's store.
type postgreSQLSLHProofReplayStore struct {
	database *DB
	records  database.ConditionalRecords
	closed   atomic.Bool
}

// NewPostgreSQLSLHProofReplayStore qualifies a real PostgreSQL driver and
// creates the proof replay table before serving proofs. The DSN and database
// override must be the same values passed to db.New. This function never logs them.
func NewPostgreSQLSLHProofReplayStore(owner *DB, driver, dataSource,
	databaseName string,
) (*postgreSQLSLHProofReplayStore, error) {
	if owner == nil || owner.DB == nil || driver != "postgresql" ||
		dataSource == "" {
		return nil, errors.New("SLH proof PostgreSQL backend is not qualified")
	}
	if _, ok := owner.DB.(*postgresql.DB); !ok {
		return nil, errors.New("SLH proof PostgreSQL driver does not match")
	}
	if owner.proofSource != sha256.Sum256([]byte(dataSource)) ||
		owner.proofDatabase != databaseName {
		return nil, errors.New("SLH proof configuration differs from the authority")
	}
	records, ok := owner.DB.(database.ConditionalRecords)
	if !ok {
		return nil, errors.New("SLH proof record operations are unavailable")
	}
	if err := owner.CreateTable(slhProofReplayTable); err != nil {
		return nil, errors.New("SLH proof PostgreSQL replay table is unavailable")
	}
	return &postgreSQLSLHProofReplayStore{
		database: owner,
		records:  records,
	}, nil
}

// ReserveSLHProof inserts a jti once across all CA instances sharing the
// logical authority and PostgreSQL database. An ambiguous database failure
// refuses the operation; retrying the same jti cannot create a second row.
func (store *postgreSQLSLHProofReplayStore) ReserveSLHProof(
	authorityID, subject, jti, compact string, expires time.Time,
) (bool, error) {
	if store == nil || store.records == nil || store.closed.Load() || authorityID == "" ||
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
	inserted, err := store.records.InsertIfAbsentContext(ctx, slhProofReplayTable, keyDigest[:], value)
	if err != nil {
		return false, err
	}
	if inserted && !time.Now().Before(expires) {
		return false, errors.New("SLH proof expired before replay reservation completed")
	}
	return inserted, nil
}

// Close disables this borrowed view without closing the authority store.
func (store *postgreSQLSLHProofReplayStore) Close() error {
	if store != nil {
		store.closed.Store(true)
	}
	return nil
}
