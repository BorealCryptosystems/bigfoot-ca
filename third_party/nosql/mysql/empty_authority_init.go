//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/smallstep/nosql/database"
)

// emptyAuthorityInit owns one physical MySQL session through the DDL and
// publication transaction. MySQL DDL commits implicitly, so a partial schema
// remains unavailable until an operator inspects and recreates it offline.
type emptyAuthorityInit struct {
	db               *DB
	conn             *sql.Conn
	mu               sync.Mutex
	target           []byte
	lockName         string
	connectionID     int64
	initPrincipal    string
	servicePrincipal string
	markerTable      []byte
	markerKey        []byte
	markerValue      []byte
	maxValueBytes    int
	begin            bool
	published        bool
	verified         bool
	tainted          bool
	closed           bool
}

func (db *DB) OpenEmptyAuthorityInit(ctx context.Context) (database.EmptyAuthorityInit, error) {
	if db == nil || db.db == nil || !db.schemaValidationOnly || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("MySQL empty authority initialization is unavailable")
	}
	operationCtx, cancel := db.emptyInitContext(ctx)
	defer cancel()
	conn, err := db.db.Conn(operationCtx)
	if err != nil {
		return nil, errors.New("MySQL initialization session is unavailable")
	}
	closeFailure := func(cause error) (database.EmptyAuthorityInit, error) {
		return nil, errors.Join(cause, conn.Close())
	}
	target, err := mysqlInitTarget(operationCtx, conn)
	if err != nil {
		return closeFailure(err)
	}
	digest := sha256.Sum256(append([]byte("bigfoot-empty-authority-v1\x00"), target...))
	name := "bf-init-" + hex.EncodeToString(digest[:24])
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(operationCtx, "SELECT GET_LOCK(?, 0)", name).
		Scan(&acquired); err != nil || !acquired.Valid || acquired.Int64 != 1 {
		return closeFailure(errors.New("MySQL initialization lock is unavailable"))
	}
	var connectionID int64
	if err := conn.QueryRowContext(operationCtx, "SELECT CONNECTION_ID()").
		Scan(&connectionID); err != nil || connectionID <= 0 {
		_, _ = conn.ExecContext(operationCtx, "SELECT RELEASE_LOCK(?)", name)
		return closeFailure(errors.New("MySQL initialization session identity is unavailable"))
	}
	init := &emptyAuthorityInit{
		db: db, conn: conn, target: target, lockName: name,
		connectionID: connectionID,
	}
	if err := init.checkHeld(operationCtx); err != nil {
		_ = init.Close()
		return nil, err
	}
	return init, nil
}

func (db *DB) emptyInitContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := db.operationTimeout
	if timeout <= 0 {
		timeout = database.DefaultSQLOperationTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

type mysqlInitQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func mysqlInitTarget(ctx context.Context, conn mysqlInitQuerier) ([]byte, error) {
	var schema, serverUUID string
	if err := conn.QueryRowContext(ctx, "SELECT DATABASE(), @@GLOBAL.server_uuid").
		Scan(&schema, &serverUUID); err != nil || schema == "" || serverUUID == "" {
		return nil, errors.New("MySQL initialization target is unavailable")
	}
	return json.Marshal(struct {
		Schema     string `json:"schema"`
		ServerUUID string `json:"serverUUID"`
	}{schema, serverUUID})
}

func (init *emptyAuthorityInit) checkHeld(ctx context.Context) error {
	return init.checkHeldOn(ctx, init.conn)
}

func (init *emptyAuthorityInit) checkHeldOn(ctx context.Context,
	querier mysqlInitQuerier,
) error {
	if init.closed {
		return errors.New("MySQL initialization session is closed")
	}
	var connectionID int64
	var owner sql.NullInt64
	if err := querier.QueryRowContext(ctx,
		"SELECT CONNECTION_ID(), IS_USED_LOCK(?)", init.lockName).
		Scan(&connectionID, &owner); err != nil ||
		connectionID != init.connectionID || !owner.Valid ||
		owner.Int64 != init.connectionID {
		return errors.New("MySQL initialization lock or session was lost")
	}
	target, err := mysqlInitTarget(ctx, querier)
	if err != nil || !bytes.Equal(target, init.target) {
		return errors.New("MySQL initialization target changed")
	}
	return nil
}

func (init *emptyAuthorityInit) withSession(ctx context.Context,
	fn func(context.Context) error,
) error {
	return init.withSessionState(ctx, false, fn)
}

func (init *emptyAuthorityInit) withSessionState(ctx context.Context,
	allowTainted bool, fn func(context.Context) error,
) error {
	if init == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("MySQL initialization session is unavailable")
	}
	init.mu.Lock()
	defer init.mu.Unlock()
	operationCtx, cancel := init.db.emptyInitContext(ctx)
	defer cancel()
	if err := init.checkHeld(operationCtx); err != nil {
		return err
	}
	if init.tainted && !allowTainted {
		return errors.New("MySQL initialization outcome is uncertain")
	}
	return fn(operationCtx)
}

func (init *emptyAuthorityInit) TargetIdentity(ctx context.Context) ([]byte, error) {
	var target []byte
	err := init.withSessionState(ctx, true, func(context.Context) error {
		target = bytes.Clone(init.target)
		return nil
	})
	return target, err
}

func (init *emptyAuthorityInit) Health(ctx context.Context) error {
	return init.withSessionState(ctx, true,
		func(context.Context) error { return nil })
}

func (init *emptyAuthorityInit) HasAnyTable(ctx context.Context) (bool, error) {
	var found bool
	err := init.withSession(ctx, func(op context.Context) error {
		return init.conn.QueryRowContext(op, `SELECT EXISTS (
			SELECT 1 FROM information_schema.TABLES
			WHERE TABLE_SCHEMA = DATABASE())`).Scan(&found)
	})
	return found, err
}

func (init *emptyAuthorityInit) VerifyRuntimeExclusion(ctx context.Context,
	initPrincipal, servicePrincipal string,
) error {
	return init.withSession(ctx, func(op context.Context) error {
		if init.published || initPrincipal == "" ||
			servicePrincipal == "" ||
			initPrincipal == servicePrincipal {
			return errors.New("invalid MySQL initialization principals")
		}
		if init.initPrincipal != "" || init.servicePrincipal != "" {
			if initPrincipal != init.initPrincipal ||
				servicePrincipal != init.servicePrincipal {
				return errors.New("MySQL initialization principals changed")
			}
		} else if init.begin {
			return errors.New("MySQL initialization principals are unavailable")
		}
		if err := init.verifyRuntimeExclusion(op,
			initPrincipal, servicePrincipal); err != nil {
			return err
		}
		if !init.begin && init.initPrincipal == "" {
			init.initPrincipal = initPrincipal
			init.servicePrincipal = servicePrincipal
		}
		return nil
	})
}

func (init *emptyAuthorityInit) verifyRuntimeExclusion(ctx context.Context,
	initPrincipal, servicePrincipal string,
) error {
	return verifyMySQLRuntimeExclusion(ctx, init.conn, initPrincipal, servicePrincipal)
}

func verifyMySQLRuntimeExclusion(ctx context.Context, q mysqlInitQuerier,
	initPrincipal, servicePrincipal string,
) error {
	var current string
	if err := q.QueryRowContext(ctx, "SELECT CURRENT_USER()").
		Scan(&current); err != nil || current != initPrincipal {
		return errors.New("MySQL initialization principal differs")
	}
	separator := strings.LastIndexByte(servicePrincipal, '@')
	if separator < 1 || separator == len(servicePrincipal)-1 ||
		len(servicePrincipal) > 288 {
		return errors.New("invalid MySQL service principal")
	}
	var count int64
	var processPrivilege string
	if err := q.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(MAX(Process_priv), '')
		FROM mysql.user WHERE CONCAT(User, '@', Host) = ?`,
		initPrincipal).Scan(&count, &processPrivilege); err != nil ||
		count != 1 || processPrivilege != "Y" {
		return errors.New("MySQL initializer cannot inspect all sessions")
	}
	user, host := servicePrincipal[:separator], servicePrincipal[separator+1:]
	var locked string
	if err := q.QueryRowContext(ctx, `SELECT account_locked FROM mysql.user
		WHERE User = ? AND Host = ?`, user, host).Scan(&locked); err != nil || locked != "Y" {
		return errors.New("MySQL service account is not locked")
	}
	var sessions int64
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*)
		FROM information_schema.PROCESSLIST WHERE USER = ?`,
		user).Scan(&sessions); err != nil || sessions != 0 {
		return errors.New("MySQL service account retains sessions")
	}
	return nil
}

// BeginEmptySchema creates the marker table first, then persists a pending
// value before any other DDL. A crash between those two effects leaves an
// occupied schema that a new initializer must refuse.
func (init *emptyAuthorityInit) BeginEmptySchema(ctx context.Context,
	markerTable, markerKey, markerValue []byte,
) error {
	return init.withSession(ctx, func(op context.Context) error {
		if init.begin || init.published || init.initPrincipal == "" ||
			!validCapacityTable(markerTable) || len(markerKey) == 0 ||
			len(markerKey) > 255 || len(markerValue) == 0 ||
			len(markerValue) > 4096 {
			return errors.New("invalid MySQL initialization marker")
		}
		var occupied bool
		if err := init.conn.QueryRowContext(op, `SELECT EXISTS (
			SELECT 1 FROM information_schema.TABLES
			WHERE TABLE_SCHEMA = DATABASE())`).Scan(&occupied); err != nil || occupied {
			return errors.New("MySQL initialization schema is not empty")
		}
		if err := init.verifyRuntimeExclusion(op,
			init.initPrincipal, init.servicePrincipal); err != nil {
			return err
		}
		query := fmt.Sprintf("CREATE TABLE %s (nkey VARBINARY(255) NOT NULL, nvalue BLOB NULL, PRIMARY KEY (nkey)) ENGINE=InnoDB",
			quoteIdentifier(string(markerTable)))
		if _, err := init.conn.ExecContext(op, query); err != nil {
			init.tainted = true
			return errors.New("MySQL initialization marker table DDL is uncertain")
		}
		init.begin = true
		init.markerTable = bytes.Clone(markerTable)
		init.markerKey = bytes.Clone(markerKey)
		init.markerValue = bytes.Clone(markerValue)
		query = fmt.Sprintf("INSERT INTO %s (nkey,nvalue) VALUES (?,?)",
			quoteIdentifier(string(markerTable)))
		markerTx, err := init.conn.BeginTx(op, nil)
		if err != nil {
			init.tainted = true
			return errors.New("MySQL initialization marker transaction is unavailable")
		}
		if err := init.checkHeldOn(op, markerTx); err != nil {
			init.tainted = true
			return errors.Join(err, markerTx.Rollback())
		}
		if _, err := markerTx.ExecContext(op, query,
			markerKey, markerValue); err != nil {
			init.tainted = true
			return errors.Join(errors.New("MySQL initialization marker insert failed"),
				markerTx.Rollback())
		}
		if err := markerTx.Commit(); err != nil {
			init.tainted = true
			return errors.New("MySQL initialization marker commit is uncertain")
		}
		if err := init.checkHeld(op); err != nil {
			init.tainted = true
			return err
		}
		if err := init.verifyMarker(op); err != nil {
			init.tainted = true
			return err
		}
		return nil
	})
}

func (init *emptyAuthorityInit) verifyMarker(ctx context.Context) error {
	query := fmt.Sprintf("SELECT nkey,SUBSTRING(nvalue,1,?) FROM %s LIMIT 2",
		quoteIdentifier(string(init.markerTable)))
	rows, err := init.conn.QueryContext(ctx, query, len(init.markerValue)+1)
	if err != nil {
		return errors.New("MySQL initialization marker cannot be read")
	}
	defer rows.Close()
	if !rows.Next() {
		return errors.New("MySQL initialization marker is missing")
	}
	var key, value []byte
	if err := rows.Scan(&key, &value); err != nil ||
		!bytes.Equal(key, init.markerKey) ||
		!bytes.Equal(value, init.markerValue) || rows.Next() ||
		rows.Err() != nil {
		return errors.New("MySQL initialization marker differs")
	}
	return nil
}

func (init *emptyAuthorityInit) CreateTable(ctx context.Context,
	bucket []byte,
) error {
	return init.withSession(ctx, func(op context.Context) error {
		if !init.begin || !validCapacityTable(bucket) ||
			bytes.Equal(bucket, init.markerTable) {
			return errors.New("invalid MySQL initialization table")
		}
		init.verified = false
		if err := init.verifyMarker(op); err != nil {
			return err
		}
		if err := init.verifyRuntimeExclusion(op,
			init.initPrincipal, init.servicePrincipal); err != nil {
			return err
		}
		query := fmt.Sprintf("CREATE TABLE %s (nkey VARBINARY(255) NOT NULL, nvalue BLOB NULL, PRIMARY KEY (nkey)) ENGINE=InnoDB",
			quoteIdentifier(string(bucket)))
		if _, err := init.conn.ExecContext(op, query); err != nil {
			init.tainted = true
			return errors.New("MySQL initialization table DDL is uncertain")
		}
		if err := init.checkHeld(op); err != nil {
			init.tainted = true
			return err
		}
		if err := init.verifyTable(op, bucket); err != nil {
			init.tainted = true
			return err
		}
		return nil
	})
}

func (init *emptyAuthorityInit) verifyTable(ctx context.Context,
	bucket []byte,
) error {
	var engine string
	if err := init.conn.QueryRowContext(ctx, `SELECT ENGINE FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND TABLE_TYPE = 'BASE TABLE'`,
		string(bucket)).Scan(&engine); err != nil || !strings.EqualFold(engine, "InnoDB") {
		return errors.New("MySQL initialization table is incompatible")
	}
	rows, err := init.conn.QueryContext(ctx, `SELECT COLUMN_NAME,COLUMN_TYPE,IS_NULLABLE,COLUMN_KEY
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
		AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION`, string(bucket))
	if err != nil {
		return errors.New("MySQL initialization table columns are incompatible")
	}
	defer rows.Close()
	for _, want := range []string{"nkey", "nvalue"} {
		if !rows.Next() {
			return errors.New("MySQL initialization table column is missing")
		}
		var name, columnType, nullable, key string
		if err := rows.Scan(&name, &columnType, &nullable, &key); err != nil ||
			name != want {
			return errors.New("MySQL initialization table column differs")
		}
		if name == "nkey" &&
			(nullable != "NO" || key != "PRI" ||
				!validKeyColumnType(columnType)) ||
			name == "nvalue" &&
				(nullable != "YES" || key != "" ||
					sqlValueTypeCapacity(columnType) == 0) {
			return errors.New("MySQL initialization table column definition differs")
		}
	}
	if rows.Next() || rows.Err() != nil {
		return errors.New("MySQL initialization table has extra columns")
	}
	return nil
}

func (init *emptyAuthorityInit) EnsureValueCapacity(ctx context.Context,
	bucket []byte, requiredBytes int,
) error {
	return init.withSession(ctx, func(op context.Context) error {
		if !init.begin || !validCapacityTable(bucket) ||
			bytes.Equal(bucket, init.markerTable) ||
			requiredBytes <= 0 || requiredBytes > maxF4ValueBytes {
			return errors.New("invalid MySQL initialization value capacity")
		}
		init.verified = false
		if err := init.verifyMarker(op); err != nil {
			return err
		}
		if err := init.verifyRuntimeExclusion(op,
			init.initPrincipal, init.servicePrincipal); err != nil {
			return err
		}
		if err := init.verifyTable(op, bucket); err != nil {
			return err
		}
		if err := init.verifyTransportCapacity(op, requiredBytes); err != nil {
			return err
		}
		columnType, err := init.valueColumnType(op, bucket)
		if err != nil {
			return err
		}
		if sqlValueTypeCapacity(columnType) >= requiredBytes {
			if requiredBytes > init.maxValueBytes {
				init.maxValueBytes = requiredBytes
			}
			return nil
		}
		query := fmt.Sprintf("ALTER TABLE %s MODIFY COLUMN nvalue MEDIUMBLOB NULL",
			quoteIdentifier(string(bucket)))
		if _, err := init.conn.ExecContext(op, query); err != nil {
			init.tainted = true
			return errors.New("MySQL initialization value DDL is uncertain")
		}
		if err := init.checkHeld(op); err != nil {
			init.tainted = true
			return err
		}
		columnType, err = init.valueColumnType(op, bucket)
		if err != nil || sqlValueTypeCapacity(columnType) < requiredBytes {
			init.tainted = true
			return errors.New("MySQL initialization value capacity remains insufficient")
		}
		if requiredBytes > init.maxValueBytes {
			init.maxValueBytes = requiredBytes
		}
		return nil
	})
}

func (init *emptyAuthorityInit) verifyTransportCapacity(ctx context.Context,
	requiredBytes int,
) error {
	if requiredBytes <= 0 || requiredBytes > maxF4ValueBytes {
		return errors.New("invalid MySQL initialization transport request")
	}
	requiredPacket := valuePacketRequirement(requiredBytes)
	if init.db.clientMaxPacket != 0 &&
		int64(init.db.clientMaxPacket) < requiredPacket {
		return errors.New("MySQL initialization client packet ceiling is too low")
	}
	var globalPacket, sessionPacket int64
	var globalMode, sessionMode string
	if err := init.conn.QueryRowContext(ctx,
		`SELECT @@GLOBAL.max_allowed_packet, @@SESSION.max_allowed_packet,
		@@GLOBAL.sql_mode, @@SESSION.sql_mode`).Scan(
		&globalPacket, &sessionPacket, &globalMode, &sessionMode); err != nil ||
		globalPacket < requiredPacket || sessionPacket < requiredPacket ||
		!mysqlStrictMode(globalMode) || !mysqlStrictMode(sessionMode) {
		return errors.New("MySQL initialization transport policy is insufficient")
	}
	return nil
}

func (init *emptyAuthorityInit) valueColumnType(ctx context.Context,
	bucket []byte,
) (string, error) {
	var columnType, nullable string
	err := init.conn.QueryRowContext(ctx, `SELECT COLUMN_TYPE, IS_NULLABLE
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
		AND TABLE_NAME = ? AND COLUMN_NAME = 'nvalue'`,
		string(bucket)).Scan(&columnType, &nullable)
	if err != nil || nullable != "YES" || sqlValueTypeCapacity(columnType) == 0 {
		return "", errors.New("MySQL initialization value column is incompatible")
	}
	return columnType, nil
}

// MySQL's proof index is represented by ordinary keyed tables. The CA owns
// their names and capacities; this method introduces no second SQL pool.
func (init *emptyAuthorityInit) PrepareSLHProofIndex(ctx context.Context) error {
	return init.withSession(ctx, func(op context.Context) error {
		if !init.begin {
			return errors.New("MySQL initialization has not begun")
		}
		if err := init.verifyMarker(op); err != nil {
			return err
		}
		return init.verifyRuntimeExclusion(op,
			init.initPrincipal, init.servicePrincipal)
	})
}

func (init *emptyAuthorityInit) VerifyExpectedTables(ctx context.Context,
	expected [][]byte, markerTable, markerKey, markerValue []byte,
) error {
	return init.withSession(ctx, func(op context.Context) error {
		if !init.begin || len(expected) == 0 || len(expected) > 512 ||
			!bytes.Equal(markerTable, init.markerTable) ||
			!bytes.Equal(markerKey, init.markerKey) ||
			!bytes.Equal(markerValue, init.markerValue) {
			return errors.New("invalid MySQL initialization inventory")
		}
		allowed := make(map[string]struct{}, len(expected)+1)
		for _, table := range expected {
			if !validCapacityTable(table) || bytes.Equal(table, markerTable) {
				return errors.New("invalid MySQL initialization table name")
			}
			name := string(table)
			if _, duplicate := allowed[name]; duplicate {
				return errors.New("duplicate MySQL initialization table name")
			}
			allowed[name] = struct{}{}
		}
		allowed[string(markerTable)] = struct{}{}
		rows, err := init.conn.QueryContext(op, `SELECT TABLE_NAME,TABLE_TYPE
			FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()
			ORDER BY TABLE_NAME LIMIT ?`, len(allowed)+1)
		if err != nil {
			return errors.New("MySQL initialization inventory cannot be read")
		}
		seen := make(map[string]struct{}, len(expected))
		for rows.Next() {
			var name, tableType string
			if err := rows.Scan(&name, &tableType); err != nil ||
				tableType != "BASE TABLE" {
				_ = rows.Close()
				return errors.New("MySQL initialization inventory contains an unexpected object")
			}
			if _, ok := allowed[name]; !ok {
				_ = rows.Close()
				return errors.New("MySQL initialization inventory contains an unexpected table")
			}
			seen[name] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return errors.New("MySQL initialization inventory is incomplete")
		}
		if err := rows.Close(); err != nil || len(seen) != len(allowed) {
			return errors.New("MySQL initialization inventory differs")
		}
		if err := init.verifyTable(op, markerTable); err != nil {
			return err
		}
		if err := init.verifyMarker(op); err != nil {
			return err
		}
		for _, table := range expected {
			if err := init.verifyTable(op, table); err != nil {
				return err
			}
			query := fmt.Sprintf("SELECT EXISTS(SELECT 1 FROM %s LIMIT 1)",
				quoteIdentifier(string(table)))
			var occupied bool
			if err := init.conn.QueryRowContext(op, query).Scan(&occupied); err != nil || occupied {
				return errors.New("MySQL initialization table is not empty")
			}
		}
		if err := init.verifyRuntimeExclusion(op,
			init.initPrincipal, init.servicePrincipal); err != nil {
			return err
		}
		if init.maxValueBytes > 0 {
			if err := init.verifyTransportCapacity(op,
				init.maxValueBytes); err != nil {
				return err
			}
		}
		init.verified = true
		return nil
	})
}

func (init *emptyAuthorityInit) Update(ctx context.Context,
	tx *database.Tx,
) error {
	return init.withSession(ctx, func(op context.Context) error {
		if !init.begin || init.published || !init.verified || tx == nil ||
			len(tx.Operations) == 0 {
			return errors.New("MySQL initialization publication is unavailable")
		}
		init.verified = false
		if err := init.verifyMarker(op); err != nil {
			return err
		}
		if err := init.verifyRuntimeExclusion(op,
			init.initPrincipal, init.servicePrincipal); err != nil {
			return err
		}
		if init.maxValueBytes > 0 {
			if err := init.verifyTransportCapacity(op,
				init.maxValueBytes); err != nil {
				return err
			}
		}
		markerCompared, markerDeleted := false, false
		for _, operation := range tx.Operations {
			if operation == nil || operation.Cmd == database.CreateTable ||
				operation.Cmd == database.DeleteTable {
				return errors.New("MySQL initialization publication cannot contain DDL")
			}
			if bytes.Equal(operation.Bucket, init.markerTable) &&
				!bytes.Equal(operation.Key, init.markerKey) {
				return errors.New("MySQL initialization marker table cannot change")
			}
			if bytes.Equal(operation.Bucket, init.markerTable) &&
				bytes.Equal(operation.Key, init.markerKey) {
				switch operation.Cmd {
				case database.CmpOrRollback:
					if markerCompared || !bytes.Equal(operation.Value,
						init.markerValue) {
						return errors.New("MySQL initialization marker comparison differs")
					}
					markerCompared = true
				case database.Delete:
					if markerDeleted {
						return errors.New("MySQL initialization marker deletion repeats")
					}
					markerDeleted = true
				default:
					return errors.New("MySQL initialization marker cannot be rewritten")
				}
			}
		}
		if !markerCompared || !markerDeleted {
			return errors.New("MySQL initialization publication lacks marker transition")
		}
		sqlTx, err := init.conn.BeginTx(op, nil)
		if err != nil {
			init.tainted = true
			return errors.New("MySQL initialization transaction cannot start")
		}
		if err := init.checkHeldOn(op, sqlTx); err != nil {
			init.tainted = true
			return errors.Join(err, sqlTx.Rollback())
		}
		if err := init.db.updateOnSQLTx(op, tx, sqlTx); err != nil {
			// A COMMIT error may still mean that the complete role/marker
			// transaction committed. Only bounded readback on a separately
			// verified handle can establish that outcome.
			init.tainted = true
			return errors.New("MySQL initialization publication outcome is uncertain")
		}
		init.published = true
		init.begin = false
		return nil
	})
}

func (init *emptyAuthorityInit) GetBounded(ctx context.Context,
	table, key []byte, limit int,
) ([]byte, error) {
	if !validCapacityTable(table) || database.ValidateBoundedGet(key, limit) != nil {
		return nil, errors.New("invalid MySQL initialization read")
	}
	var value []byte
	err := init.withSessionState(ctx, true, func(op context.Context) error {
		query := fmt.Sprintf("SELECT SUBSTRING(nvalue,1,?) FROM %s WHERE nkey=?",
			quoteIdentifier(string(table)))
		err := init.conn.QueryRowContext(op, query, limit+1, key).Scan(&value)
		if errors.Is(err, sql.ErrNoRows) {
			return database.ErrNotFound
		}
		if err != nil || len(value) > limit {
			return errors.New("MySQL initialization read failed or exceeds limit")
		}
		return nil
	})
	return value, err
}

func (init *emptyAuthorityInit) Close() error {
	if init == nil {
		return nil
	}
	init.mu.Lock()
	defer init.mu.Unlock()
	if init.closed {
		return nil
	}
	init.closed = true
	ctx, cancel := init.db.emptyInitContext(context.Background())
	defer cancel()
	var released sql.NullInt64
	err := init.conn.QueryRowContext(ctx, "SELECT RELEASE_LOCK(?)",
		init.lockName).Scan(&released)
	if err == nil && (!released.Valid || released.Int64 != 1) {
		err = errors.New("MySQL initialization lock was not held")
	}
	return errors.Join(err, init.conn.Close())
}
