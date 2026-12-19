//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/smallstep/nosql/database"
)

// emptyAuthorityInit owns one backend and one uncommitted PostgreSQL DDL
// transaction. Losing either makes publication impossible; no pooled fallback
// or transaction retry is permitted.
type emptyAuthorityInit struct {
	db               *DB
	conn             *sql.Conn
	tx               *sql.Tx
	sessionCtx       context.Context
	sessionCancel    context.CancelFunc
	key              int64
	backend          int64
	target           []byte
	initPrincipal    string
	servicePrincipal string
	markerTable      []byte
	markerKey        []byte
	markerValue      []byte
	excluded         bool
	verified         bool
	indexPrepared    bool
	failed           bool
	closed           bool
	mu               sync.Mutex
}

func emptyInitContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, errors.New("PostgreSQL initialization context is unavailable")
	}
	if timeout <= 0 {
		timeout = database.DefaultSQLOperationTimeout
	}
	bounded, cancel := context.WithTimeout(ctx, timeout)
	return bounded, cancel, nil
}

func emptyInitName(name []byte) (string, error) {
	if len(name) == 0 || len(name) > 63 {
		return "", errors.New("invalid PostgreSQL initialization table name")
	}
	for i, c := range name {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c == '_' || i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return "", errors.New("invalid PostgreSQL initialization table name")
	}
	return string(name), nil
}

func emptyInitTarget(ctx context.Context, q authorityLeaseQuerier) ([]byte, error) {
	var cluster, databaseName, schemaName string
	var databaseOID, schemaOID int64
	if err := q.QueryRowContext(ctx, `
		SELECT control.system_identifier::text, db.oid::bigint,
		       ns.oid::bigint, db.datname, ns.nspname
		FROM pg_control_system() AS control
		JOIN pg_database AS db ON db.datname = current_database()
		JOIN pg_namespace AS ns ON ns.nspname = current_schema()`).Scan(
		&cluster, &databaseOID, &schemaOID, &databaseName, &schemaName); err != nil {
		return nil, fmt.Errorf("inspect PostgreSQL initialization target: %w", err)
	}
	if cluster == "" || databaseName == "" || schemaName == "" ||
		databaseOID <= 0 || schemaOID <= 0 {
		return nil, errors.New("PostgreSQL initialization target is incomplete")
	}
	return json.Marshal(struct {
		Cluster     string `json:"cluster"`
		Database    string `json:"database"`
		DatabaseOID int64  `json:"databaseOID"`
		Schema      string `json:"schema"`
		SchemaOID   int64  `json:"schemaOID"`
	}{cluster, databaseName, databaseOID, schemaName, schemaOID})
}

// OpenEmptyAuthorityInit opens a dedicated session on an existing database.
// The ordinary schema-validation handle still refuses DDL; only this explicit
// capability can create the first authority schema.
func (db *DB) OpenEmptyAuthorityInit(ctx context.Context) (database.EmptyAuthorityInit, error) {
	if db == nil || db.db == nil || !db.schemaValidationOnly {
		return nil, errors.New("PostgreSQL empty authority initialization requires an existing database")
	}
	queryCtx, cancel, err := emptyInitContext(ctx, db.operationTimeout)
	if err != nil {
		return nil, err
	}
	defer cancel()
	conn, err := db.db.Conn(queryCtx)
	if err != nil {
		return nil, fmt.Errorf("open PostgreSQL initialization session: %w", err)
	}
	target, err := emptyInitTarget(queryCtx, conn)
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	material := append([]byte("bigfoot-empty-authority-init-v1\x00"), target...)
	digest := sha256.Sum256(material)
	key := int64(binary.BigEndian.Uint64(digest[:8]))
	var acquired bool
	var backend int64
	if err := conn.QueryRowContext(queryCtx,
		"SELECT pg_try_advisory_lock($1), pg_backend_pid()", key).
		Scan(&acquired, &backend); err != nil {
		return nil, errors.Join(fmt.Errorf("acquire PostgreSQL initialization lock: %w", err), conn.Close())
	}
	if !acquired {
		return nil, errors.Join(errors.New("PostgreSQL authority initialization is active elsewhere"), conn.Close())
	}
	session := &emptyAuthorityInit{
		db:      db,
		conn:    conn,
		key:     key,
		backend: backend,
		target:  target,
	}
	session.sessionCtx, session.sessionCancel = context.WithCancel(ctx)
	if err := session.health(queryCtx); err != nil {
		return nil, errors.Join(err, session.Close())
	}
	return session, nil
}

func (s *emptyAuthorityInit) querier() authorityLeaseQuerier {
	if s.tx != nil {
		return s.tx
	}
	return s.conn
}

func (s *emptyAuthorityInit) health(ctx context.Context) error {
	if s.closed || s.conn == nil {
		return errors.New("PostgreSQL initialization session is closed")
	}
	classID := int64(uint32(uint64(s.key) >> 32))
	objectID := int64(uint32(s.key))
	var backend int64
	var held bool
	const lockQuery = `SELECT pg_backend_pid(), EXISTS (
		SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
		AND pid = pg_backend_pid() AND granted AND mode = 'ExclusiveLock'
		AND classid::bigint = $1 AND objid::bigint = $2 AND objsubid = 1)`
	if err := s.querier().QueryRowContext(ctx, lockQuery, classID, objectID).
		Scan(&backend, &held); err != nil {
		return fmt.Errorf("verify PostgreSQL initialization lock: %w", err)
	}
	if backend != s.backend || !held {
		return errors.New("PostgreSQL initialization lock is not held on its original backend")
	}
	target, err := emptyInitTarget(ctx, s.querier())
	if err != nil {
		return err
	}
	if !bytes.Equal(target, s.target) {
		return errors.New("PostgreSQL initialization target changed")
	}
	return nil
}

func (s *emptyAuthorityInit) Health(ctx context.Context) error {
	if s == nil {
		return errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	return s.health(queryCtx)
}

func (s *emptyAuthorityInit) TargetIdentity(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return nil, err
	}
	return bytes.Clone(s.target), nil
}

func (s *emptyAuthorityInit) verifyRuntimeExclusion(ctx context.Context,
	initPrincipal, servicePrincipal string,
) error {
	if initPrincipal == "" || servicePrincipal == "" ||
		len(initPrincipal) > 63 || len(servicePrincipal) > 63 ||
		initPrincipal == servicePrincipal ||
		strings.TrimSpace(initPrincipal) != initPrincipal ||
		strings.TrimSpace(servicePrincipal) != servicePrincipal {
		return errors.New("invalid PostgreSQL initialization principal inventory")
	}
	var current, session string
	var canInspectAll bool
	if err := s.querier().QueryRowContext(ctx, `
		SELECT current_user, session_user,
		       r.rolsuper OR pg_has_role(current_user,
		           'pg_read_all_stats', 'MEMBER')
		FROM pg_roles AS r WHERE r.rolname = current_user`).Scan(
		&current, &session, &canInspectAll); err != nil {
		return fmt.Errorf("inspect PostgreSQL initialization role: %w", err)
	}
	if current != initPrincipal || session != initPrincipal || !canInspectAll {
		return errors.New("PostgreSQL initialization principal or session visibility differs")
	}
	var serviceOID uint32
	var canLogin bool
	if err := s.querier().QueryRowContext(ctx,
		"SELECT oid, rolcanlogin FROM pg_roles WHERE rolname = $1",
		servicePrincipal).Scan(&serviceOID, &canLogin); err != nil {
		return fmt.Errorf("inspect PostgreSQL service principal: %w", err)
	}
	if canLogin {
		return errors.New("PostgreSQL service principal can still log in")
	}
	var sessions int64
	if err := s.querier().QueryRowContext(ctx,
		"SELECT count(*) FROM pg_stat_activity WHERE usesysid = $1",
		serviceOID).Scan(&sessions); err != nil {
		return fmt.Errorf("inspect PostgreSQL service sessions: %w", err)
	}
	if sessions != 0 {
		return errors.New("PostgreSQL service principal retains sessions")
	}
	return nil
}

func (s *emptyAuthorityInit) VerifyRuntimeExclusion(ctx context.Context,
	initPrincipal, servicePrincipal string,
) error {
	if s == nil {
		return errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return err
	}
	if s.excluded && (s.initPrincipal != initPrincipal || s.servicePrincipal != servicePrincipal) {
		return errors.New("PostgreSQL initialization principal inventory changed")
	}
	if err := s.verifyRuntimeExclusion(queryCtx, initPrincipal, servicePrincipal); err != nil {
		return err
	}
	s.initPrincipal = initPrincipal
	s.servicePrincipal = servicePrincipal
	s.excluded = true
	return nil
}

func (s *emptyAuthorityInit) hasAnyTable(ctx context.Context) (bool, error) {
	var found bool
	// Check every schema relation that could occupy an application table name.
	err := s.querier().QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_class AS c JOIN pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relkind IN ('r','p','v','m','S','f'))`).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("inspect PostgreSQL initialization schema: %w", err)
	}
	return found, nil
}

func (s *emptyAuthorityInit) HasAnyTable(ctx context.Context) (bool, error) {
	if s == nil {
		return false, errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return false, err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return false, err
	}
	return s.hasAnyTable(queryCtx)
}

func (s *emptyAuthorityInit) BeginEmptySchema(ctx context.Context,
	markerTable, markerKey, markerValue []byte,
) error {
	if s == nil {
		return errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name, err := emptyInitName(markerTable)
	if err != nil || len(markerKey) == 0 || len(markerKey) > 255 || len(markerValue) != sha256.Size {
		return errors.New("invalid PostgreSQL initialization marker")
	}
	if !s.excluded || s.tx != nil || s.closed || s.failed {
		return errors.New("PostgreSQL initialization is not ready for schema creation")
	}
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return err
	}
	if err := s.verifyRuntimeExclusion(queryCtx, s.initPrincipal, s.servicePrincipal); err != nil {
		return err
	}
	occupied, err := s.hasAnyTable(queryCtx)
	if err != nil {
		return err
	}
	if occupied {
		return errors.New("PostgreSQL initialization requires an empty schema")
	}
	// BeginTx keeps its context for the transaction's entire lifetime. A
	// per-statement timeout here would roll back the DDL as soon as this method
	// returns; use the initialization lifecycle context instead.
	tx, err := s.conn.BeginTx(s.sessionCtx, nil)
	if err != nil {
		s.failed = true
		return fmt.Errorf("begin PostgreSQL authority schema transaction: %w", err)
	}
	s.tx = tx
	if err := s.health(queryCtx); err != nil {
		s.tx = nil
		s.failed = true
		return errors.Join(err, tx.Rollback())
	}
	if err := s.verifyRuntimeExclusion(queryCtx, s.initPrincipal, s.servicePrincipal); err != nil {
		s.tx = nil
		s.failed = true
		return errors.Join(err, tx.Rollback())
	}
	occupied, err = s.hasAnyTable(queryCtx)
	if err != nil || occupied {
		if err == nil {
			err = errors.New("PostgreSQL initialization schema changed before DDL")
		}
		s.tx = nil
		s.failed = true
		return errors.Join(err, tx.Rollback())
	}
	ddl := fmt.Sprintf("CREATE TABLE %s (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey))", quoteIdentifier(name))
	if _, err := tx.ExecContext(queryCtx, ddl); err != nil {
		s.tx = nil
		s.failed = true
		return errors.Join(fmt.Errorf("create PostgreSQL initialization marker: %w", err), tx.Rollback())
	}
	if _, err := tx.ExecContext(queryCtx,
		fmt.Sprintf("INSERT INTO %s (nkey,nvalue) VALUES ($1,$2)", quoteIdentifier(name)),
		markerKey, markerValue); err != nil {
		s.tx = nil
		s.failed = true
		return errors.Join(fmt.Errorf("write PostgreSQL initialization marker: %w", err), tx.Rollback())
	}
	s.markerTable = bytes.Clone(markerTable)
	s.markerKey = bytes.Clone(markerKey)
	s.markerValue = bytes.Clone(markerValue)
	return nil
}

func (s *emptyAuthorityInit) CreateTable(ctx context.Context, bucket []byte) error {
	if s == nil {
		return errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name, err := emptyInitName(bucket)
	if err != nil {
		return err
	}
	if s.tx == nil || s.closed || s.failed || name == string(s.markerTable) {
		return errors.New("PostgreSQL initialization table creation is unavailable")
	}
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return err
	}
	if err := s.verifyRuntimeExclusion(queryCtx, s.initPrincipal, s.servicePrincipal); err != nil {
		return err
	}
	ddl := fmt.Sprintf("CREATE TABLE %s (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey))", quoteIdentifier(name))
	if _, err := s.tx.ExecContext(queryCtx, ddl); err != nil {
		s.failed = true
		return fmt.Errorf("create PostgreSQL authority table %s: %w", name, err)
	}
	s.verified = false
	return nil
}

func (s *emptyAuthorityInit) EnsureValueCapacity(ctx context.Context,
	bucket []byte, requiredBytes int,
) error {
	if s == nil {
		return errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verified = false
	name, err := emptyInitName(bucket)
	if err != nil || requiredBytes <= 0 || requiredBytes >= 1<<30 {
		return errors.New("invalid PostgreSQL initialization value capacity")
	}
	if s.tx == nil || s.closed || s.failed {
		return errors.New("PostgreSQL initialization transaction is unavailable")
	}
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return err
	}
	var columns, valueColumns int
	identifier := quoteIdentifier(name)
	if err := s.tx.QueryRowContext(queryCtx, `SELECT count(*),
		count(*) FILTER (WHERE attname = 'nvalue' AND atttypid = 'bytea'::regtype)
		FROM pg_attribute WHERE attrelid = to_regclass($1)
		AND attnum > 0 AND NOT attisdropped`, identifier).
		Scan(&columns, &valueColumns); err != nil {
		return fmt.Errorf("inspect PostgreSQL initialization value column: %w", err)
	}
	if columns != 2 || valueColumns != 1 {
		return errors.New("PostgreSQL authority value column is incompatible")
	}
	return nil
}

func (s *emptyAuthorityInit) PrepareSLHProofIndex(ctx context.Context) error {
	if s == nil {
		return errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tx == nil || s.closed || s.failed {
		return errors.New("PostgreSQL initialization transaction is unavailable")
	}
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return err
	}
	if err := s.verifyRuntimeExclusion(queryCtx, s.initPrincipal, s.servicePrincipal); err != nil {
		return err
	}
	const indexDDL = `CREATE INDEX slh_proof_certificate_path_thumb_v1_idx
		ON slh_proof_certificate_path_v1 ((substring(nkey from 1 for 32)))`
	if _, err := s.tx.ExecContext(queryCtx, indexDDL); err != nil {
		s.failed = true
		return fmt.Errorf("create PostgreSQL SLH proof index: %w", err)
	}
	s.indexPrepared = true
	s.verified = false
	return nil
}

func (s *emptyAuthorityInit) GetBounded(ctx context.Context,
	bucket, key []byte, limit int,
) ([]byte, error) {
	if s == nil {
		return nil, errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name, err := emptyInitName(bucket)
	if err != nil {
		return nil, err
	}
	if err := database.ValidateBoundedGet(key, limit); err != nil {
		return nil, err
	}
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return nil, err
	}
	query := fmt.Sprintf("SELECT substring(nvalue from 1 for $1) FROM %s WHERE nkey = $2", quoteIdentifier(name))
	var value []byte
	if err := s.querier().QueryRowContext(queryCtx, query, limit+1, key).Scan(&value); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, database.ErrNotFound
		}
		return nil, fmt.Errorf("read PostgreSQL initialization value: %w", err)
	}
	if len(value) > limit {
		return nil, errors.New("PostgreSQL initialization value exceeds limit")
	}
	return value, nil
}

func (s *emptyAuthorityInit) verifyTableShape(ctx context.Context, name string) error {
	identifier := quoteIdentifier(name)
	var columns, keyColumns, valueColumns, primaryKeys int
	if err := s.tx.QueryRowContext(ctx, `SELECT count(*),
		count(*) FILTER (WHERE attname = 'nkey' AND atttypid = 'bytea'::regtype AND attnotnull),
		count(*) FILTER (WHERE attname = 'nvalue' AND atttypid = 'bytea'::regtype AND NOT attnotnull)
		FROM pg_attribute WHERE attrelid = to_regclass($1)
		AND attnum > 0 AND NOT attisdropped`, identifier).
		Scan(&columns, &keyColumns, &valueColumns); err != nil {
		return fmt.Errorf("inspect PostgreSQL authority table shape: %w", err)
	}
	if err := s.tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_index AS i
		JOIN pg_attribute AS a ON a.attrelid = i.indrelid AND a.attname = 'nkey'
		WHERE i.indrelid = to_regclass($1) AND i.indisprimary AND i.indisvalid
		AND i.indnkeyatts = 1 AND i.indkey[0] = a.attnum`, identifier).
		Scan(&primaryKeys); err != nil {
		return fmt.Errorf("inspect PostgreSQL authority table key: %w", err)
	}
	if columns != 2 || keyColumns != 1 || valueColumns != 1 || primaryKeys != 1 {
		return errors.New("PostgreSQL authority table has an incompatible shape")
	}
	return nil
}

func (s *emptyAuthorityInit) VerifyExpectedTables(ctx context.Context,
	expected [][]byte, markerTable, markerKey, markerValue []byte,
) error {
	if s == nil {
		return errors.New("PostgreSQL initialization session is absent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verified = false
	if s.tx == nil || s.closed || s.failed || !bytes.Equal(markerTable, s.markerTable) ||
		!bytes.Equal(markerKey, s.markerKey) || !bytes.Equal(markerValue, s.markerValue) ||
		len(expected) == 0 || len(expected) > 1024 {
		return errors.New("invalid PostgreSQL authority schema inventory")
	}
	for _, bucket := range expected {
		if bytes.Equal(bucket, []byte("slh_proof_certificate_path_v1")) &&
			!s.indexPrepared {
			return errors.New("PostgreSQL SLH proof index is not prepared")
		}
	}
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return err
	}
	if err := s.verifyRuntimeExclusion(queryCtx, s.initPrincipal, s.servicePrincipal); err != nil {
		return err
	}
	names := make([]string, 0, len(expected)+1)
	seen := make(map[string]struct{}, len(expected)+1)
	for _, bucket := range expected {
		name, err := emptyInitName(bucket)
		if err != nil {
			return err
		}
		if _, exists := seen[name]; exists || name == string(s.markerTable) {
			return errors.New("duplicate PostgreSQL authority schema table")
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	names = append(names, string(s.markerTable))
	sort.Strings(names)
	rows, err := s.tx.QueryContext(queryCtx, `
		SELECT c.relname, c.relkind FROM pg_class AS c
		JOIN pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relkind IN ('r','p','v','m','S','f')
		ORDER BY c.relname`)
	if err != nil {
		return fmt.Errorf("inspect PostgreSQL authority schema inventory: %w", err)
	}
	actual := make([]string, 0, len(names)+1)
	for rows.Next() {
		var name, kind string
		if err := rows.Scan(&name, &kind); err != nil {
			return errors.Join(fmt.Errorf("read PostgreSQL authority schema inventory: %w", err), rows.Close())
		}
		if kind != "r" {
			return errors.Join(errors.New("PostgreSQL authority schema contains a non-table relation"), rows.Close())
		}
		actual = append(actual, name)
		if len(actual) > len(names) {
			return errors.Join(errors.New("PostgreSQL authority schema contains unexpected relations"), rows.Close())
		}
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return fmt.Errorf("read PostgreSQL authority schema inventory: %w", err)
	}
	if len(actual) != len(names) {
		return errors.New("PostgreSQL authority schema inventory is incomplete")
	}
	for i := range names {
		if actual[i] != names[i] {
			return errors.New("PostgreSQL authority schema inventory differs")
		}
	}
	for _, name := range names {
		identifier := quoteIdentifier(name)
		if err := s.verifyTableShape(queryCtx, name); err != nil {
			return err
		}
		var count int
		if name == string(s.markerTable) {
			var key, value []byte
			if err := s.tx.QueryRowContext(queryCtx,
				fmt.Sprintf("SELECT nkey,nvalue FROM %s LIMIT 1", identifier)).
				Scan(&key, &value); err != nil {
				return fmt.Errorf("read PostgreSQL authority initialization marker: %w", err)
			}
			if !bytes.Equal(key, markerKey) || !bytes.Equal(value, markerValue) {
				return errors.New("PostgreSQL authority initialization marker differs")
			}
			if err := s.tx.QueryRowContext(queryCtx,
				fmt.Sprintf("SELECT count(*) FROM %s", identifier)).Scan(&count); err != nil {
				return fmt.Errorf("count PostgreSQL authority initialization markers: %w", err)
			}
			if count != 1 {
				return errors.New("PostgreSQL authority initialization marker count differs")
			}
			continue
		}
		var occupied bool
		if err := s.tx.QueryRowContext(queryCtx,
			fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM %s)", identifier)).
			Scan(&occupied); err != nil {
			return fmt.Errorf("inspect PostgreSQL authority table emptiness: %w", err)
		}
		if occupied {
			return errors.New("PostgreSQL authority table is not empty")
		}
	}
	s.verified = true
	return nil
}

func (s *emptyAuthorityInit) Update(ctx context.Context, tx *database.Tx) error {
	if s == nil || tx == nil || len(tx.Operations) == 0 {
		return errors.New("PostgreSQL authority activation transaction is empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tx == nil || s.closed || s.failed || !s.excluded || !s.verified {
		return errors.New("PostgreSQL authority activation is not ready")
	}
	if len(tx.Operations) < 2 || tx.Operations[0] == nil ||
		tx.Operations[0].Cmd != database.CmpOrRollback ||
		tx.Operations[1] == nil || tx.Operations[1].Cmd != database.Delete ||
		!bytes.Equal(tx.Operations[0].Bucket, s.markerTable) ||
		!bytes.Equal(tx.Operations[1].Bucket, s.markerTable) ||
		!bytes.Equal(tx.Operations[0].Key, s.markerKey) ||
		!bytes.Equal(tx.Operations[1].Key, s.markerKey) ||
		!bytes.Equal(tx.Operations[0].Value, s.markerValue) {
		return errors.New("PostgreSQL authority activation must first compare and remove its pending marker")
	}
	markerCompared := false
	markerDeleted := false
	for _, operation := range tx.Operations {
		if operation == nil || operation.Cmd == database.CreateTable || operation.Cmd == database.DeleteTable {
			return errors.New("PostgreSQL authority activation contains DDL")
		}
		if !bytes.Equal(operation.Bucket, s.markerTable) {
			continue
		}
		if !bytes.Equal(operation.Key, s.markerKey) {
			return errors.New("PostgreSQL authority activation changes a different marker")
		}
		switch operation.Cmd {
		case database.CmpOrRollback:
			if markerCompared || markerDeleted || !bytes.Equal(operation.Value, s.markerValue) {
				return errors.New("PostgreSQL authority activation marker comparison differs")
			}
			markerCompared = true
		case database.Delete:
			if !markerCompared || markerDeleted {
				return errors.New("PostgreSQL authority activation marker deletion differs")
			}
			markerDeleted = true
		default:
			return errors.New("PostgreSQL authority activation has an invalid marker operation")
		}
	}
	if !markerCompared || !markerDeleted {
		return errors.New("PostgreSQL authority activation must remove the pending marker")
	}
	queryCtx, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	if err := s.health(queryCtx); err != nil {
		return err
	}
	if err := s.verifyRuntimeExclusion(queryCtx, s.initPrincipal, s.servicePrincipal); err != nil {
		return err
	}
	// updateOnSQLTx commits this very transaction. A COMMIT error may have an
	// uncertain outcome and must never trigger a second activation attempt.
	sqlTx := s.tx
	s.tx = nil
	s.verified = false
	result, _ := s.db.updateOnSQLTx(queryCtx, tx, sqlTx)
	return result
}

func (s *emptyAuthorityInit) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var rollbackErr error
	if s.tx != nil {
		rollbackErr = s.tx.Rollback()
		s.tx = nil
	}
	if s.sessionCancel != nil {
		s.sessionCancel()
	}
	ctx, cancel := s.db.operationContext()
	defer cancel()
	var released bool
	unlockErr := s.conn.QueryRowContext(ctx,
		"SELECT pg_advisory_unlock($1)", s.key).Scan(&released)
	if unlockErr == nil && !released {
		unlockErr = errors.New("PostgreSQL initialization lock was not held")
	}
	return errors.Join(rollbackErr, unlockErr, s.conn.Close())
}
