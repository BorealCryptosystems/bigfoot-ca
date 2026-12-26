//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
)

const insertSLHProofReplayMySQL = `
INSERT INTO slh_proof_replay_v1 (nkey, nvalue)
VALUES (?, ?)
ON DUPLICATE KEY UPDATE nvalue = nvalue`

const selectSLHProofReplayMySQL = `
SELECT CASE WHEN OCTET_LENGTH(nvalue) <= ? THEN nvalue ELSE NULL END
FROM slh_proof_replay_v1 WHERE nkey = ?`

// mySQLSLHProofStore uses one pool for bounded proof reads and one-shot
// operations. Certificate writes use database.Update so their proof index and
// authority certificate commit in the same transaction.
type mySQLSLHProofStore struct {
	database   *DB
	connection *sql.DB
	closeOnce  sync.Once
	closeErr   error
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
	parsed, err := mysqldriver.ParseDSN(dataSource)
	if err != nil || parsed.ClientFoundRows {
		return nil, errors.New("SLH proof MySQL connection is invalid")
	}
	if databaseName != "" {
		parsed.DBName = databaseName
	}
	if parsed.DBName == "" {
		return nil, errors.New("SLH proof MySQL database name is absent")
	}
	connection, err := sql.Open("mysql", parsed.FormatDSN())
	if err != nil {
		return nil, errors.New("SLH proof MySQL connection is unavailable")
	}
	// This is an additional pool beside the authority driver's pool. Keep it
	// bounded even when the latter uses database/sql's unlimited default.
	maxConnections := driver.MaxOpenConns()
	if maxConnections <= 0 {
		maxConnections = 1
	}
	connection.SetMaxOpenConns(maxConnections)
	ctx, cancel := context.WithTimeout(context.Background(),
		database.DefaultSQLOperationTimeout)
	defer cancel()
	if err := connection.PingContext(ctx); err != nil {
		_ = connection.Close()
		return nil, errors.New("SLH proof MySQL connection is unavailable")
	}
	if parsed.MaxAllowedPacket != 0 &&
		parsed.MaxAllowedPacket < 2*maxSLHProofStoredValueBytes {
		_ = connection.Close()
		return nil, errors.New("SLH proof MySQL client packet ceiling is insufficient")
	}
	var globalPacket, sessionPacket int64
	var globalMode, sessionMode string
	if err := connection.QueryRowContext(ctx, `
		SELECT @@GLOBAL.max_allowed_packet, @@SESSION.max_allowed_packet,
		       @@GLOBAL.sql_mode, @@SESSION.sql_mode`).Scan(
		&globalPacket, &sessionPacket, &globalMode, &sessionMode); err != nil ||
		globalPacket < 2*maxSLHProofStoredValueBytes ||
		sessionPacket < 2*maxSLHProofStoredValueBytes ||
		!slhProofMySQLStrictMode(globalMode) ||
		!slhProofMySQLStrictMode(sessionMode) {
		_ = connection.Close()
		return nil, errors.New("SLH proof MySQL packet or strict-mode policy is unavailable")
	}
	primaryTarget, err := db.SQLMigrationTargetIdentity(ctx)
	if err != nil {
		_ = connection.Close()
		return nil, errors.New("SLH proof MySQL authority target is unavailable")
	}
	var schema, serverUUID string
	if err := connection.QueryRowContext(ctx,
		`SELECT DATABASE(), @@GLOBAL.server_uuid`).Scan(
		&schema, &serverUUID); err != nil || schema == "" || serverUUID == "" {
		_ = connection.Close()
		return nil, errors.New("SLH proof MySQL query target is unavailable")
	}
	secondaryTarget, err := json.Marshal(struct {
		Schema     string `json:"schema"`
		ServerUUID string `json:"serverUUID"`
	}{schema, serverUUID})
	if err != nil || !bytes.Equal(primaryTarget, secondaryTarget) {
		_ = connection.Close()
		return nil, errors.New("SLH proof MySQL pools select different authorities")
	}
	store := &mySQLSLHProofStore{
		database:   db,
		connection: connection,
	}
	db.slhProofMySQL = store
	db.slhProofCertificateIndex.Store(true)
	return store, nil
}

func slhProofMySQLStrictMode(value string) bool {
	for _, mode := range strings.Split(strings.ToUpper(value), ",") {
		switch strings.TrimSpace(mode) {
		case "STRICT_ALL_TABLES", "STRICT_TRANS_TABLES":
			return true
		}
	}
	return false
}

// ReserveSLHProof performs an insert-once transaction. A duplicate means the
// jti was already used. An uncertain COMMIT fails closed; reusing this jti
// cannot create another row or issue a second authorization.
func (store *mySQLSLHProofStore) ReserveSLHProof(authorityID, subject,
	jti, compact string, expires time.Time,
) (bool, error) {
	if store == nil || store.connection == nil || authorityID == "" ||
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
	result, err := store.connection.ExecContext(ctx,
		insertSLHProofReplayMySQL, keyDigest[:], value)
	if err != nil {
		if store.replayReadbackMatches(keyDigest, value) {
			return slhProofReservationStillValid(expires)
		}
		return false, errors.New("SLH proof MySQL replay store is unavailable")
	}
	changed, err := result.RowsAffected()
	if err != nil {
		if store.replayReadbackMatches(keyDigest, value) {
			return slhProofReservationStillValid(expires)
		}
		return false, errors.New("SLH proof MySQL replay outcome is uncertain")
	}
	switch changed {
	case 1:
		return slhProofReservationStillValid(expires)
	case 0:
		return false, nil
	default:
		return false, errors.New("SLH proof MySQL replay outcome is invalid")
	}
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
	var actual []byte
	if err := store.connection.QueryRowContext(ctx,
		selectSLHProofReplayMySQL, len(expected), key[:]).Scan(&actual); err != nil {
		return false
	}
	return bytes.Equal(actual, expected)
}

func (store *mySQLSLHProofStore) Close() error {
	if store == nil || store.connection == nil {
		return nil
	}
	store.closeOnce.Do(func() {
		store.closeErr = store.connection.Close()
	})
	return store.closeErr
}
