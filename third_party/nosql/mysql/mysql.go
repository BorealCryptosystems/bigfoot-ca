//go:build !nomysql

// Modified by BorealCryptosystems in 2026 for conditional SQL writes and schema validation.

package mysql

import (
	"bytes"
	"context"
	"database/sql"
	stderrors "errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/pkg/errors"
	"github.com/smallstep/nosql/database"
)

// DB is a wrapper over *sql.DB,
type DB struct {
	db                   *sql.DB
	operationTimeout     time.Duration
	schemaValidationOnly bool
	clientMaxPacket      int
	boundedMTCCRL        atomic.Bool
}

func (db *DB) operationContext() (context.Context, context.CancelFunc) {
	timeout := db.operationTimeout
	if timeout <= 0 {
		timeout = database.DefaultSQLOperationTimeout
	}
	return context.WithTimeout(context.Background(), timeout)
}

// ServerNow reads UTC at the start of this statement, independently of the
// connection's session time zone.
func (db *DB) ServerNow(ctx context.Context) (time.Time, error) {
	if db == nil || db.db == nil || ctx == nil {
		return time.Time{}, errors.New("MySQL server clock is unavailable")
	}
	timeout := db.operationTimeout
	if timeout <= 0 {
		timeout = database.DefaultSQLOperationTimeout
	}
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var micros int64
	const query = "SELECT TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', UTC_TIMESTAMP(6))"
	if err := db.db.QueryRowContext(queryCtx, query).Scan(&micros); err != nil {
		return time.Time{}, errors.Wrap(err, "MySQL server clock read failed")
	}
	return time.UnixMicro(micros).UTC(), nil
}

// Open creates a Driver and connects to the database with the given address
// and access details.
func (db *DB) Open(dataSourceName string, opt ...database.Option) error {
	opts := &database.Options{}
	for _, o := range opt {
		if err := o(opts); err != nil {
			return err
		}
	}
	if opts.File != nil {
		return database.ErrOpNotSupported
	}
	db.operationTimeout = opts.SQLOperationTimeout
	db.schemaValidationOnly = opts.SQLSchemaValidationOnly
	if db.operationTimeout <= 0 {
		db.operationTimeout = database.DefaultSQLOperationTimeout
	}
	ctx, cancel := db.operationContext()
	defer cancel()

	parsedDSN, err := mysql.ParseDSN(dataSourceName)
	if err != nil {
		return errors.Wrap(err, "parse database from dataSource")
	}
	if parsedDSN.ClientFoundRows {
		return errors.New("MySQL clientFoundRows=true is incompatible with conditional database writes")
	}
	db.clientMaxPacket = parsedDSN.MaxAllowedPacket
	// Database name in DSN is ignored if explicitly set
	if opts.Database == "" {
		opts.Database = parsedDSN.DBName
	}
	if opts.Database == "" {
		return errors.New("MySQL database name is missing")
	}
	parsedDSN.DBName = opts.Database
	opened, err := sql.Open("mysql", parsedDSN.FormatDSN())
	if err != nil {
		return errors.Wrap(err, "error opening MySQL database")
	}
	opened.SetMaxOpenConns(opts.MaxOpenConns)
	connectErr := opened.PingContext(ctx)
	if connectErr == nil {
		db.db = opened
		return nil
	}
	if closeErr := opened.Close(); closeErr != nil {
		return errors.Wrapf(connectErr, "error connecting to MySQL database; connection close also failed: %v", closeErr)
	}
	var mysqlErr *mysql.MySQLError
	if !errors.As(connectErr, &mysqlErr) || mysqlErr.Number != 1049 {
		return errors.Wrap(connectErr, "error connecting to MySQL database")
	}
	if db.schemaValidationOnly {
		return errors.New("MySQL database does not exist; run the schema migration")
	}

	// Only a missing database requires the privilege to create one.
	parsedDSN.DBName = ""
	bootstrapDB, err := sql.Open("mysql", parsedDSN.FormatDSN())
	if err != nil {
		return errors.Wrap(err, "error connecting to mysql")
	}
	bootstrapDB.SetMaxOpenConns(opts.MaxOpenConns)
	_, createErr := bootstrapDB.ExecContext(ctx, "CREATE DATABASE IF NOT EXISTS "+quoteIdentifier(opts.Database))
	closeErr := bootstrapDB.Close()
	if createErr != nil {
		if closeErr != nil {
			return errors.Wrapf(createErr, "error creating database %s; bootstrap connection close also failed: %v", opts.Database, closeErr)
		}
		return errors.Wrapf(createErr, "error creating database %s (if not exists)", opts.Database)
	}
	if closeErr != nil {
		return errors.Wrap(closeErr, "error closing MySQL bootstrap connection")
	}
	parsedDSN.DBName = opts.Database
	opened, err = sql.Open("mysql", parsedDSN.FormatDSN())
	if err != nil {
		return errors.Wrapf(err, "error connecting to mysql database")
	}
	opened.SetMaxOpenConns(opts.MaxOpenConns)
	if err := opened.PingContext(ctx); err != nil {
		if closeErr := opened.Close(); closeErr != nil {
			return errors.Wrapf(err, "error connecting to MySQL database; connection close also failed: %v", closeErr)
		}
		return errors.Wrap(err, "error connecting to MySQL database")
	}
	db.db = opened

	return nil
}

// Close shutsdown the database driver.
func (db *DB) Close() error {
	return errors.WithStack(db.db.Close())
}

// SetMaxOpenConns limits concurrent connections from this SQL pool.
func (db *DB) SetMaxOpenConns(limit int) {
	db.db.SetMaxOpenConns(limit)
}

// MaxOpenConns reports the configured limit; zero means no limit.
func (db *DB) MaxOpenConns() int {
	return db.db.Stats().MaxOpenConnections
}

func quoteIdentifier(identifier string) string {
	return "`" + strings.ReplaceAll(identifier, "`", "``") + "`"
}

func getQry(bucket []byte) string {
	return fmt.Sprintf("SELECT nvalue FROM %s WHERE nkey = ?", quoteIdentifier(string(bucket)))
}

func getQryForUpdate(bucket []byte) string {
	return fmt.Sprintf("SELECT nvalue FROM %s WHERE nkey = ? FOR UPDATE", quoteIdentifier(string(bucket)))
}

const maxMTCCRLCompareBytes = 4 << 20
const maxACMEStoredJSONCompareBytes = 65_535
const maxMTCSQLEffectCompareBytes = 32 << 10

func (db *DB) compareValueLimit(bucket, key []byte) int {
	if db.boundedMTCCRL.Load() && bytes.Equal(bucket, []byte("x509_crl")) {
		return maxMTCCRLCompareBytes
	}
	if bytes.Equal(bucket, []byte("bigfoot_authority_role_v1")) &&
		(bytes.Equal(key, []byte("mtc-sql-active-effect-v2")) ||
			bytes.HasPrefix(key, []byte("mtc-sql-effect-v2:"))) {
		return maxMTCSQLEffectCompareBytes
	}
	if bytes.Equal(bucket, []byte("bigfoot_authority_role_v1")) &&
		bytes.Equal(key, []byte("mtc-sql-confirmed-checkpoint-v2")) {
		return 4096
	}
	switch string(bucket) {
	case "acme_external_account_keys", "wire_acme_dpop_token", "wire_acme_oidc_token":
		return maxACMEStoredJSONCompareBytes
	case "acme_external_account_keyID_provisionerID_index":
		return 65_535
	case "acme_external_account_keyID_reference_index":
		return 1_024
	case "acme_external_account_key_account_index":
		return 255
	default:
		return 0
	}
}

// EnableBoundedMTCCRLUpdates is set only for the MTC authority after its
// offline schema and transport preflight. Classic SQL CRLs keep their own
// storage contract.
func (db *DB) EnableBoundedMTCCRLUpdates() {
	db.boundedMTCCRL.Store(true)
}

func (db *DB) readForUpdate(ctx context.Context, sqlTx *sql.Tx,
	bucket, key []byte,
) ([]byte, error) {
	query := getQryForUpdate(bucket)
	limit, err := database.MTCTrustCompareLimit(bucket, key)
	if err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = db.compareValueLimit(bucket, key)
	}
	if limit > 0 {
		query = fmt.Sprintf("SELECT SUBSTRING(nvalue, 1, %d) FROM %s WHERE nkey = ? FOR UPDATE",
			limit+1, quoteIdentifier(string(bucket)))
	}
	var current []byte
	err = sqlTx.QueryRowContext(ctx, query, key).Scan(&current)
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(current) > limit {
		return nil, errors.New("SQL comparison value exceeds limit")
	}
	return current, nil
}

func insertUpdateQry(bucket []byte) string {
	return fmt.Sprintf("INSERT INTO %s(nkey, nvalue) VALUES(?,?) ON DUPLICATE KEY UPDATE nvalue = ?", quoteIdentifier(string(bucket)))
}

func insertIfAbsentQry(bucket []byte) string {
	return fmt.Sprintf("INSERT INTO %s(nkey, nvalue) VALUES(?,?) ON DUPLICATE KEY UPDATE nvalue = nvalue", quoteIdentifier(string(bucket)))
}

func delQry(bucket []byte) string {
	return fmt.Sprintf("DELETE FROM %s WHERE nkey = ?", quoteIdentifier(string(bucket)))
}

func createTableQry(bucket []byte) string {
	return fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s(nkey VARBINARY(255), nvalue BLOB, PRIMARY KEY (nkey));", quoteIdentifier(string(bucket)))
}

func deleteTableQry(bucket []byte) string {
	return fmt.Sprintf("DROP TABLE %s", quoteIdentifier(string(bucket)))
}

// Get retrieves the column/row with given key.
func (db *DB) Get(bucket, key []byte) ([]byte, error) {
	return db.GetContext(context.Background(), bucket, key)
}

// GetContext preserves Get semantics with caller cancellation and the existing
// operation timeout, without opening a write transaction or new pool.
func (db *DB) GetContext(ctx context.Context, bucket, key []byte) (value []byte, err error) {
	if err := database.ValidateContextGet(ctx); err != nil {
		return nil, err
	}
	ctx, cancel, err := db.recordContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { value, err = database.FinishContextRead(ctx, value, err) }()
	var val string
	err = db.db.QueryRowContext(ctx, getQry(bucket), key).Scan(&val)
	switch {
	case err == sql.ErrNoRows:
		return nil, errors.Wrapf(database.ErrNotFound, "%s/%s not found", bucket, key)
	case err != nil:
		return nil, errors.Wrapf(err, "failed to get %s/%s", bucket, key)
	default:
		return []byte(val), nil
	}
}

// Set inserts the key and value into the given bucket(column).
func (db *DB) Set(bucket, key, value []byte) error {
	ctx, cancel := db.operationContext()
	defer cancel()
	_, err := db.db.ExecContext(ctx, insertUpdateQry(bucket), key, value, value)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return errors.Wrapf(err, "failed to set %s/%s; outcome may be uncertain", bucket, key)
		}
		return errors.Wrapf(err, "failed to set %s/%s", bucket, key)
	}
	return nil
}

// Del deletes a row from the database.
func (db *DB) Del(bucket, key []byte) error {
	ctx, cancel := db.operationContext()
	defer cancel()
	_, err := db.db.ExecContext(ctx, delQry(bucket), key)
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errors.Wrapf(err, "failed to delete %s/%s; outcome may be uncertain", bucket, key)
	}
	return errors.Wrapf(err, "failed to delete %s/%s", bucket, key)
}

// List returns the full list of entries in a column.
func (db *DB) List(bucket []byte) ([]*database.Entry, error) {
	return db.ListContext(context.Background(), bucket)
}

// ListContext preserves List semantics while observing caller cancellation.
func (db *DB) ListContext(ctx context.Context, bucket []byte) (entries []*database.Entry, err error) {
	if err := database.ValidateContextList(ctx); err != nil {
		return nil, err
	}
	ctx, cancel, err := db.recordContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { entries, err = database.FinishContextList(ctx, entries, err) }()
	rows, err := db.db.QueryContext(ctx, fmt.Sprintf("SELECT nkey, nvalue FROM %s", quoteIdentifier(string(bucket))))
	if err != nil {
		estr := err.Error()
		if strings.HasPrefix(estr, "Error 1146") {
			return nil, errors.Wrapf(database.ErrNotFound, "%s", estr)
		}
		return nil, errors.Wrapf(err, "error querying table %s", bucket)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			err = stderrors.Join(err, errors.Wrap(closeErr, "error closing list rows"))
		}
	}()
	var key, value string
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		err := rows.Scan(&key, &value)
		if err != nil {
			return nil, errors.Wrap(err, "error getting key and value from row")
		}
		entries = append(entries, &database.Entry{
			Bucket: bucket,
			Key:    []byte(key),
			Value:  []byte(value),
		})
	}
	err = rows.Err()
	if err != nil {
		return nil, errors.Wrap(err, "error accessing row")
	}
	return entries, nil
}

// HasAny checks for one row without loading table contents.
func (db *DB) HasAny(bucket []byte) (bool, error) {
	ctx, cancel := db.operationContext()
	defer cancel()
	query := fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM %s LIMIT 1)",
		quoteIdentifier(string(bucket)))
	var found bool
	if err := db.db.QueryRowContext(ctx, query).Scan(&found); err != nil {
		return false, errors.Wrapf(err, "failed to inspect table %s", bucket)
	}
	return found, nil
}

// TableExists checks the selected schema without creating a table.
func (db *DB) TableExists(bucket []byte) (bool, error) {
	ctx, cancel := db.operationContext()
	defer cancel()
	var found bool
	err := db.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?
		AND TABLE_TYPE = 'BASE TABLE')`, string(bucket)).Scan(&found)
	if err != nil {
		return false, errors.Wrapf(err, "failed to inspect table %s", bucket)
	}
	return found, nil
}

// HasAnyTable reports whether the selected schema contains any application
// table. A new MTC authority may only claim an empty namespace.
func (db *DB) HasAnyTable() (bool, error) {
	ctx, cancel := db.operationContext()
	defer cancel()
	var found bool
	err := db.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE')`).Scan(&found)
	if err != nil {
		return false, errors.Wrap(err, "failed to inspect MySQL schema")
	}
	return found, nil
}

// CmpAndSwap modifies the value at the given bucket and key (to newValue)
// only if the existing (current) value matches oldValue.
func (db *DB) CmpAndSwap(bucket, key, oldValue, newValue []byte) ([]byte, bool, error) {
	ctx, cancel := db.operationContext()
	defer cancel()
	return db.cmpAndSwapOnce(ctx, bucket, key, oldValue, newValue)
}

func (db *DB) cmpAndSwapOnce(ctx context.Context, bucket, key, oldValue, newValue []byte) ([]byte, bool, error) {
	sqlTx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, errors.WithStack(err)
	}

	val, swapped, err := db.cmpAndSwap(ctx, sqlTx, bucket, key, oldValue, newValue)
	switch {
	case err != nil:
		if rollbackErr := sqlTx.Rollback(); rollbackErr != nil {
			return nil, false, fmt.Errorf("CmpAndSwap transaction on %s/%s failed: %w; rollback failed: %v", bucket, key, err, rollbackErr)
		}
		return nil, false, err
	case swapped:
		if err := sqlTx.Commit(); err != nil {
			return nil, false, errors.Wrapf(err, "failed to commit MySQL transaction")
		}
		return val, swapped, nil
	default:
		if err := sqlTx.Rollback(); err != nil {
			return nil, false, errors.Wrapf(err, "failed to rollback read-only CmpAndSwap transaction on %s/%s", bucket, key)
		}
		return val, swapped, err
	}
}

func (db *DB) cmpAndSwap(ctx context.Context, sqlTx *sql.Tx, bucket, key, oldValue, newValue []byte) ([]byte, bool, error) {
	if err := database.ValidateMTCTrustComparison(bucket, key, oldValue, newValue); err != nil {
		return nil, false, err
	}
	if len(key) > 255 {
		return nil, false, errors.New("database key exceeds 255 bytes")
	}
	if db.boundedMTCCRL.Load() && bytes.Equal(bucket, []byte("x509_crl")) &&
		len(newValue) > maxMTCCRLCompareBytes {
		return nil, false, errors.New("MTC SQL CRL write exceeds limit")
	}
	if oldValue == nil {
		result, err := sqlTx.ExecContext(ctx, insertIfAbsentQry(bucket), key, newValue)
		if err != nil {
			return nil, false, errors.Wrap(err, "failed to conditionally set database key")
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return nil, false, errors.Wrap(err, "failed to determine conditional insert result")
		}
		switch changed {
		case 1:
			return newValue, true, nil
		case 0:
			// The duplicate row is held exclusively until this transaction ends.
			current, err := db.readForUpdate(ctx, sqlTx, bucket, key)
			if err != nil {
				return nil, false, errors.Wrap(err, "failed to read conflicting database key")
			}
			return current, false, nil
		default:
			return nil, false, errors.New("unexpected conditional insert row count")
		}
	}
	current, err := db.readForUpdate(ctx, sqlTx, bucket, key)

	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if oldValue == nil || current == nil || !bytes.Equal(current, oldValue) {
		return current, false, nil
	}

	if _, err = sqlTx.ExecContext(ctx, insertUpdateQry(bucket), key, newValue, newValue); err != nil {
		return nil, false, errors.Wrapf(err, "failed to set %s/%s", bucket, key)
	}
	return newValue, true, nil
}

// Update performs multiple commands on one read-write transaction.
func (db *DB) Update(tx *database.Tx) error {
	ctx, cancel := db.operationContext()
	defer cancel()
	return db.updateOnce(ctx, tx)
}

func (db *DB) updateOnce(ctx context.Context, tx *database.Tx) error {
	sqlTx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return stderrors.Join(database.ErrTransactionNotStarted, errors.WithStack(err))
	}
	return db.updateOnSQLTx(ctx, tx, sqlTx)
}

func (db *DB) updateOnSQLTx(ctx context.Context, tx *database.Tx,
	sqlTx *sql.Tx,
) error {
	return db.updateOnSQLTxWithCancellation(ctx, ctx, tx, sqlTx)
}

// updateOnSQLTxWithCancellation separates a pinned session's bounded native
// requests from cooperative request cancellation. Cancellation is observed
// between requests and before commit, without discarding the owning connection.
func (db *DB) updateOnSQLTxWithCancellation(ctx, request context.Context, tx *database.Tx,
	sqlTx *sql.Tx,
) error {
	rollback := func(err error) error {
		if rollbackErr := sqlTx.Rollback(); rollbackErr != nil {
			return fmt.Errorf("UPDATE failed: %w; rollback failed: %v", err, rollbackErr)
		}
		return errors.Wrap(err, "UPDATE failed")
	}
	type slot struct{ bucket, key string }
	absent := make(map[slot]struct{})
	for _, q := range tx.Operations {
		if err := request.Err(); err != nil {
			return rollback(err)
		}
		currentSlot := slot{string(q.Bucket), string(q.Key)}
		if db.boundedMTCCRL.Load() && bytes.Equal(q.Bucket, []byte("x509_crl")) &&
			(q.Cmd == database.Set || q.Cmd == database.CmpAndSwap) &&
			len(q.Value) > maxMTCCRLCompareBytes {
			return rollback(errors.New("MTC SQL CRL write exceeds limit"))
		}
		// create or delete buckets
		var err error
		switch q.Cmd {
		case database.CreateTable:
			if db.schemaValidationOnly {
				return rollback(database.ErrOpNotSupported)
			}
			_, err := sqlTx.ExecContext(ctx, createTableQry(q.Bucket))
			if err != nil {
				return rollback(errors.Wrapf(err, "failed to create table %s", q.Bucket))
			}
		case database.DeleteTable:
			if db.schemaValidationOnly {
				return rollback(database.ErrOpNotSupported)
			}
			_, err := sqlTx.ExecContext(ctx, deleteTableQry(q.Bucket))
			if err != nil {
				estr := err.Error()
				if strings.HasPrefix(err.Error(), "Error 1051") {
					return rollback(errors.Wrapf(database.ErrNotFound, "%s", estr))
				}
				return rollback(errors.Wrapf(err, "failed to delete table %s", q.Bucket))
			}
		case database.Get:
			if _, reserved := absent[currentSlot]; reserved {
				return rollback(database.ErrNotFound)
			}
			var val []byte
			// Keep the row locked through later writes in this transaction.
			val, err = db.readForUpdate(ctx, sqlTx, q.Bucket, q.Key)
			switch {
			case err == sql.ErrNoRows:
				return rollback(errors.Wrapf(database.ErrNotFound, "%s/%s not found", q.Bucket, q.Key))
			case err != nil:
				return rollback(errors.Wrapf(err, "failed to get %s/%s", q.Bucket, q.Key))
			case val == nil:
				return rollback(errors.New("SQL value is null"))
			default:
				q.Result = val
			}
		case database.Set:
			if _, err = sqlTx.ExecContext(ctx, insertUpdateQry(q.Bucket), q.Key, q.Value, q.Value); err != nil {
				return rollback(errors.Wrapf(err, "failed to set %s/%s", q.Bucket, q.Key))
			}
			delete(absent, currentSlot)
		case database.Delete:
			if _, err = sqlTx.ExecContext(ctx, delQry(q.Bucket), q.Key); err != nil {
				return rollback(errors.Wrapf(err, "failed to delete %s/%s", q.Bucket, q.Key))
			}
			delete(absent, currentSlot)
		case database.CmpAndSwap:
			if err := database.ValidateMTCTrustComparison(q.Bucket, q.Key, q.CmpValue, q.Value); err != nil {
				return rollback(err)
			}
			if _, reserved := absent[currentSlot]; reserved && q.CmpValue == nil {
				_, err = sqlTx.ExecContext(ctx, insertUpdateQry(q.Bucket),
					q.Key, q.Value, q.Value)
				q.Result, q.Swapped = q.Value, err == nil
				delete(absent, currentSlot)
			} else {
				q.Result, q.Swapped, err = db.cmpAndSwap(ctx, sqlTx,
					q.Bucket, q.Key, q.CmpValue, q.Value)
			}
			if err != nil {
				return rollback(errors.Wrapf(err, "failed to load-or-store %s/%s", q.Bucket, q.Key))
			}
		case database.CmpOrRollback:
			if err := database.ValidateMTCTrustComparison(q.Bucket, q.Key, q.Value); err != nil {
				return rollback(err)
			}
			if q.Value == nil {
				if _, reserved := absent[currentSlot]; reserved {
					continue
				}
				result, insertErr := sqlTx.ExecContext(ctx,
					insertIfAbsentQry(q.Bucket), q.Key, nil)
				if insertErr != nil {
					return rollback(insertErr)
				}
				inserted, countErr := result.RowsAffected()
				if countErr != nil {
					return rollback(countErr)
				}
				if inserted != 1 {
					return rollback(database.ErrCompareFailed)
				}
				absent[currentSlot] = struct{}{}
				continue
			}
			actual, readErr := db.readForUpdate(ctx, sqlTx,
				q.Bucket, q.Key)
			if errors.Is(readErr, sql.ErrNoRows) ||
				readErr == nil && (actual == nil || !bytes.Equal(actual, q.Value)) {
				return rollback(database.ErrCompareFailed)
			}
			if readErr != nil {
				return rollback(readErr)
			}
		case database.BeforeServerTime, database.AtOrAfterServerTime, database.ServerTimeWindow:
			before := time.Now()
			var micros int64
			const query = "SELECT TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', UTC_TIMESTAMP(6))"
			if err := sqlTx.QueryRowContext(ctx, query).Scan(&micros); err != nil {
				return rollback(errors.Wrap(err, "MySQL transaction clock read failed"))
			}
			now := time.UnixMicro(micros)
			if !q.TimeCondition(before, now, time.Now()) {
				return rollback(database.ErrTimeConditionFailed)
			}
		default:
			return rollback(database.ErrOpNotSupported)
		}
	}
	for key := range absent {
		if _, err := sqlTx.ExecContext(ctx, delQry([]byte(key.bucket)),
			[]byte(key.key)); err != nil {
			return rollback(err)
		}
	}

	if err := request.Err(); err != nil {
		return rollback(err)
	}
	if err := sqlTx.Commit(); err != nil {
		return errors.Wrap(err, "UPDATE commit failed; outcome may be uncertain")
	}
	return nil
}

// CreateTable creates a table in the database.
func (db *DB) CreateTable(bucket []byte) error {
	ctx, cancel := db.operationContext()
	defer cancel()
	if db.schemaValidationOnly {
		return db.verifyTable(ctx, bucket)
	}
	_, err := db.db.ExecContext(ctx, createTableQry(bucket))
	if err != nil {
		return errors.Wrapf(err, "failed to create table %s", bucket)
	}
	return db.verifyTable(ctx, bucket)
}

// verifyTable rejects a pre-existing table that cannot provide the uniqueness
// and rollback guarantees used by conditional writes.
func (db *DB) verifyTable(ctx context.Context, bucket []byte) error {
	var engine string
	err := db.db.QueryRowContext(ctx, `SELECT ENGINE FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND TABLE_TYPE = 'BASE TABLE'`, string(bucket)).Scan(&engine)
	if err != nil {
		return errors.Wrapf(err, "failed to inspect table %s", bucket)
	}
	if !strings.EqualFold(engine, "InnoDB") {
		return errors.Errorf("incompatible SQL table %s: InnoDB is required", bucket)
	}

	rows, err := db.db.QueryContext(ctx, `SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY
		FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?
		ORDER BY ORDINAL_POSITION`, string(bucket))
	if err != nil {
		return errors.Wrapf(err, "failed to inspect columns of table %s", bucket)
	}
	defer rows.Close()
	for _, want := range []string{"nkey", "nvalue"} {
		if !rows.Next() {
			return errors.Errorf("incompatible SQL table %s: required column missing", bucket)
		}
		var name, columnType, nullable, key string
		if err := rows.Scan(&name, &columnType, &nullable, &key); err != nil {
			return errors.Wrapf(err, "failed to inspect columns of table %s", bucket)
		}
		if name != want {
			return errors.Errorf("incompatible SQL table %s: unexpected column definition", bucket)
		}
		if name == "nkey" && (nullable != "NO" || key != "PRI" || !validKeyColumnType(columnType)) {
			return errors.Errorf("incompatible SQL table %s: unexpected column definition", bucket)
		}
		if name == "nvalue" && (nullable != "YES" || key != "" || !validValueColumnType(columnType)) {
			return errors.Errorf("incompatible SQL table %s: unexpected column definition", bucket)
		}
	}
	if rows.Next() {
		return errors.Errorf("incompatible SQL table %s: unexpected extra column", bucket)
	}
	if err := rows.Err(); err != nil {
		return errors.Wrapf(err, "failed to inspect columns of table %s", bucket)
	}
	return nil
}

func validKeyColumnType(columnType string) bool {
	const prefix = "varbinary("
	columnType = strings.ToLower(columnType)
	if !strings.HasPrefix(columnType, prefix) || !strings.HasSuffix(columnType, ")") {
		return false
	}
	capacity, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(columnType, prefix), ")"))
	return err == nil && capacity >= 255
}

func validValueColumnType(columnType string) bool {
	switch strings.ToLower(columnType) {
	case "blob", "mediumblob", "longblob":
		return true
	default:
		return false
	}
}

// DeleteTable deletes a table in the database.
func (db *DB) DeleteTable(bucket []byte) error {
	if db.schemaValidationOnly {
		return database.ErrOpNotSupported
	}
	ctx, cancel := db.operationContext()
	defer cancel()
	_, err := db.db.ExecContext(ctx, deleteTableQry(bucket))
	if err != nil {
		estr := err.Error()
		if strings.HasPrefix(estr, "Error 1051") {
			return errors.Wrapf(database.ErrNotFound, "%s", estr)
		}
		return errors.Wrapf(err, "failed to delete table %s", bucket)
	}
	return nil
}
