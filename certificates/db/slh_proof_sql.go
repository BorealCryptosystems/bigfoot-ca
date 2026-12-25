// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type proofFormat uint8

const (
	postgresProofFormat proofFormat = iota + 1
	mysqlProofFormat
)

// sqlProofStore borrows the authority's adapter. Closing this view disables
// new proof work without closing the pool owned by DB.Shutdown.
type sqlProofStore struct {
	database *DB
	records  database.ProofRecords
	format   proofFormat
	closed   atomic.Bool
}

func (db *DB) matchesProofSource(source, name string) bool {
	return source != "" && db.sqlDatabase == name && db.sqlSource == sha256.Sum256([]byte(source))
}

func (store *sqlProofStore) available() bool {
	if store == nil || store.closed.Load() {
		return false
	}
	driver, ok := store.records.(nosql.DB)
	if !ok {
		return false
	}
	backend := sqlBackend(driver)
	return store.format == postgresProofFormat && backend == nosql.PostgreSQLDriver ||
		store.format == mysqlProofFormat && backend == nosql.MySQLDriver
}

func (store *sqlProofStore) Close() error {
	if store != nil {
		store.closed.Store(true)
	}
	return nil
}

// ReserveSLHProof preserves the wire encoding of the two existing stores.
// A fresh MySQL claim identifies this writer after a lost acknowledgement.
func (store *sqlProofStore) ReserveSLHProof(authorityID, subject,
	jti, compact string, expires time.Time,
) (bool, error) {
	if !store.available() || authorityID == "" ||
		subject == "" || jti == "" || compact == "" ||
		len(authorityID) > maxSLHProofStoredValueBytes ||
		len(subject) > maxSLHProofStoredValueBytes ||
		len(jti) > maxSLHProofStoredValueBytes ||
		len(compact) > maxSLHProofStoredValueBytes ||
		!expires.After(time.Now()) {
		return false, errors.New("SLH proof replay reservation is invalid")
	}
	var keyMaterial []byte
	for _, field := range []string{"bigfoot-ca/slh-proof-v1", authorityID, jti} {
		keyMaterial = binary.BigEndian.AppendUint64(keyMaterial,
			uint64(len(field)))
		keyMaterial = append(keyMaterial, field...)
	}
	keyDigest := sha256.Sum256(keyMaterial)
	tokenDigest := sha256.Sum256([]byte(compact))

	value := make([]byte, 8+sha256.Size)
	binary.BigEndian.PutUint64(value[:8], uint64(expires.Unix()))
	copy(value[8:], tokenDigest[:])
	if store.format == mysqlProofFormat {
		var claim [slhProofMySQLClaimBytes]byte
		if _, err := rand.Read(claim[:]); err != nil {
			return false, errors.New("SLH proof replay randomness is unavailable")
		}
		value = append(value, claim[:]...)
	}
	ctx, cancel := context.WithDeadline(context.Background(), expires)
	defer cancel()
	inserted, err := store.records.InsertProofReplay(ctx, keyDigest, value)
	if err != nil {
		return false, errors.New("SLH proof replay reservation failed or uncertain")
	}
	if inserted && !time.Now().Before(expires) {
		return false, errors.New("SLH proof expired before reservation completed")
	}
	return inserted, nil
}

func (store *sqlProofStore) createHandle(ctx context.Context, key [sha256.Size]byte, encoded []byte, expiry time.Time) (bool, error) {
	if !store.available() || ctx == nil || ctx.Err() != nil || !expiry.After(time.Now()) ||
		len(encoded) == 0 || len(encoded) > maxSLHProofStoredValueBytes {
		return false, errors.New("SLH proof handle request is invalid")
	}
	query, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	inserted, err := store.records.InsertProofHandle(query, key, encoded)
	if err != nil {
		return false, errors.New("SLH proof handle creation failed or uncertain")
	}
	if inserted && !time.Now().Before(expiry) {
		return false, errors.New("SLH proof handle expired during creation")
	}
	return inserted, nil
}

func (store *sqlProofStore) lookupHandle(ctx context.Context, key [sha256.Size]byte, maxBytes int64) ([]byte, error) {
	if !store.available() || ctx == nil || ctx.Err() != nil || maxBytes <= 0 {
		return nil, errors.New("SLH proof handle lookup is invalid")
	}
	encoded, err := store.records.ReadProofHandle(ctx, key, min(maxBytes, maxSLHProofStoredValueBytes))
	if err != nil {
		return nil, errors.New("SLH proof handle is unavailable")
	}
	return encoded, nil
}

func (store *sqlProofStore) consumeHandle(ctx context.Context, key [sha256.Size]byte, encoded []byte) (bool, error) {
	if !store.available() || ctx == nil || ctx.Err() != nil || len(encoded) == 0 || len(encoded) > maxSLHProofStoredValueBytes {
		return false, errors.New("SLH proof handle consumption is invalid")
	}
	marker := []byte{1}
	if store.format == mysqlProofFormat {
		var claim [slhProofMySQLClaimBytes]byte
		if _, err := rand.Read(claim[:]); err != nil {
			return false, errors.New("SLH proof handle randomness is unavailable")
		}
		marker = append(marker, claim[:]...)
	}
	consumed, err := store.records.ConsumeProofHandle(ctx, key, encoded, marker)
	if err != nil {
		return false, errors.New("SLH proof handle consumption failed or uncertain")
	}
	return consumed, nil
}

var _ slhProofSQLHandleStore = (*sqlProofStore)(nil)
