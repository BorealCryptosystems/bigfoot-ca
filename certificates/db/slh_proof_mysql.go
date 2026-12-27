//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"time"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
)

// mySQLSLHProofStore borrows the authority's nosql handle.
type mySQLSLHProofStore struct {
	database *DB
	records  database.ConditionalRecords
	closed   atomic.Bool
}

// EnableMySQLSLHProofCertificateIndex selects the MySQL multi-instance proof
// backend. Tables and value capacity must already have been prepared offline;
// a service handle never widens a BLOB or creates a missing schema.
func (db *DB) EnableMySQLSLHProofCertificateIndex(dataSource,
	databaseName string,
) (SLHProofReplayStore, error) {
	if db == nil || db.DB == nil || dataSource == "" {
		return nil, errors.New("SLH proof MySQL database is unavailable")
	}
	db.slhProofCertificateMu.Lock()
	defer db.slhProofCertificateMu.Unlock()
	if db.slhProofCertificateIndex.Load() ||
		db.activeSLHProofSQLIndex() != nil {
		return nil, errors.New("SLH proof certificate index is already enabled")
	}
	driver, ok := db.DB.(*mysql.DB)
	if !ok {
		return nil, errors.New("SLH proof MySQL driver does not match")
	}
	for _, table := range [][]byte{
		slhProofReplayTable,
		slhProofCertificateTable,
		slhProofCertificatePathTable,
		slhProofHandleTable,
	} {
		exists, err := driver.TableExists(table)
		if err != nil || !exists {
			return nil, errors.New("SLH proof MySQL table is unavailable")
		}
	}
	if err := db.EnsureMySQLSLHProofCapacity(false); err != nil {
		return nil, err
	}
	if db.proofSource != sha256.Sum256([]byte(dataSource)) ||
		db.proofDatabase != databaseName {
		return nil, errors.New("SLH proof configuration differs from the authority")
	}
	records, ok := db.DB.(database.ConditionalRecords)
	if !ok {
		return nil, errors.New("SLH proof record operations are unavailable")
	}
	store := &mySQLSLHProofStore{database: db, records: records}
	db.slhProofMySQL = store
	db.slhProofCertificateIndex.Store(true)
	return store, nil
}

// ReserveSLHProof performs an insert-once transaction. A duplicate means the
// jti was already used. An uncertain COMMIT fails closed; reusing this jti
// cannot create another row or issue a second authorization.
func (store *mySQLSLHProofStore) ReserveSLHProof(authorityID, subject,
	jti, compact string, expires time.Time,
) (bool, error) {
	if store == nil || store.records == nil || store.closed.Load() || authorityID == "" ||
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
	value := make([]byte, 8+sha256.Size+slhProofMySQLClaimBytes)
	binary.BigEndian.PutUint64(value[:8], uint64(expires.Unix()))
	copy(value[8:8+sha256.Size], tokenDigest[:])
	if _, err := rand.Read(value[8+sha256.Size:]); err != nil {
		return false, errors.New("SLH proof replay randomness is unavailable")
	}
	deadline := time.Now().Add(database.DefaultSQLOperationTimeout)
	if expires.Before(deadline) {
		deadline = expires
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	changed, err := store.records.InsertIfAbsentContext(ctx, slhProofReplayTable, keyDigest[:], value)
	if err != nil {
		// Observation never erases a failed write's diagnostic or authorizes a
		// replay. A matching claim records only that this write became durable.
		return store.replayReadbackMatches(keyDigest, value), err
	}
	if changed {
		return slhProofReservationStillValid(expires)
	}
	return false, nil
}

func slhProofReservationStillValid(expires time.Time) (bool, error) {
	if !time.Now().Before(expires) {
		return false, errors.New("SLH proof expired before replay reservation completed")
	}
	return true, nil
}

func (store *mySQLSLHProofStore) replayReadbackMatches(
	key [sha256.Size]byte, expected []byte,
) bool {
	ctx, cancel := context.WithTimeout(context.Background(),
		database.DefaultSQLOperationTimeout)
	defer cancel()
	actual, err := store.records.GetBoundedContext(ctx, slhProofReplayTable, key[:], len(expected))
	return err == nil && bytes.Equal(actual, expected)
}

// Close disables this view; its owner remains responsible for the store.
func (store *mySQLSLHProofStore) Close() error {
	if store != nil {
		store.closed.Store(true)
	}
	return nil
}
