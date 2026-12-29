//go:build !nopgx

// Modified by BorealCryptosystems in 2026 for conditional SQL writes and schema validation.

package postgresql

import (
	"bytes"
	"context"
	"database/sql"
	stderrors "errors"
	"fmt"
	"math/rand"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	pgxstdlib "github.com/jackc/pgx/v5/stdlib"
	"github.com/pkg/errors"
	"github.com/smallstep/nosql/database"
)

// DB is a wrapper over *sql.DB,
type DB struct {
	db                   *sql.DB
	operationTimeout     time.Duration
	schemaValidationOnly bool
	boundedMTCCRL        atomic.Bool
}

func (db *DB) operationContext() (context.Context, context.CancelFunc) {
	timeout := db.operationTimeout
	if timeout <= 0 {
		timeout = database.DefaultSQLOperationTimeout
	}
	return context.WithTimeout(context.Background(), timeout)
}

// ServerNow reads the PostgreSQL wall clock, not the transaction-start clock.
func (db *DB) ServerNow(ctx context.Context) (time.Time, error) {
	if db == nil || db.db == nil || ctx == nil {
		return time.Time{}, errors.New("PostgreSQL server clock is unavailable")
	}
	timeout := db.operationTimeout
	if timeout <= 0 {
		timeout = database.DefaultSQLOperationTimeout
	}
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var now time.Time
	if err := db.db.QueryRowContext(queryCtx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return time.Time{}, errors.Wrap(err, "PostgreSQL server clock read failed")
	}
	return now.UTC(), nil
}

func quoteIdentifier(identifier string) string {
	parts := strings.Split(identifier, ".")
	return pgx.Identifier(parts).Sanitize()
}

func createDatabase(ctx context.Context, config *pgx.ConnConfig) error {
	db := config.Database
	if db == "" {
		// If no explicit database name is given, PostgreSQL defaults to the
		// database with the same name as the user.
		db = config.User
		if db == "" {
			return errors.New("error creating database: database name is missing")
		}
	}

	// The database "template1" is the default template for all new databases,
	// so it should always exist.
	tempConfig := config.Copy()
	tempConfig.Database = "template1"

	conn, err := pgx.ConnectConfig(ctx, tempConfig)
	if err != nil {
		return errors.Wrap(err, "error connecting to PostgreSQL")
	}
	defer conn.Close(context.Background())

	_, err = conn.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s", quoteIdentifier(db)))
	if err != nil {
		if !strings.Contains(err.Error(), "(SQLSTATE 42P04)") {
			return errors.Wrapf(err, "error creating database %s (if not exists)", db)
		}
	}

	return nil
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

	config, err := pgx.ParseConfig(dataSourceName)
	if err != nil {
		return errors.Wrap(err, "error parsing PostgreSQL DSN")
	}
	// An explicit database name overrides one parsed from the DSN.
	if opts.Database != "" {
		config.Database = opts.Database
	}

	// Attempt to open the database.
	opened := pgxstdlib.OpenDB(*config)
	opened.SetMaxOpenConns(opts.MaxOpenConns)
	err = opened.PingContext(ctx)
	if err != nil && strings.Contains(err.Error(), "(SQLSTATE 3D000)") {
		if db.schemaValidationOnly {
			_ = opened.Close()
			return errors.New("PostgreSQL database does not exist; run the schema migration")
		}
		if closeErr := opened.Close(); closeErr != nil {
			return errors.Wrap(closeErr, "error closing PostgreSQL connection before database creation")
		}
		// The database does not exist. Create it.
		err = createDatabase(ctx, config)
		if err != nil {
			return err
		}

		// Attempt to open the database again.
		opened = pgxstdlib.OpenDB(*config)
		opened.SetMaxOpenConns(opts.MaxOpenConns)
		err = opened.PingContext(ctx)
	}
	if err != nil {
		if closeErr := opened.Close(); closeErr != nil {
			return errors.Wrapf(err, "error connecting to PostgreSQL database; connection close also failed: %v", closeErr)
		}
		return errors.Wrapf(err, "error connecting to PostgreSQL database")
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

func getAllQry(bucket []byte) string {
	return fmt.Sprintf("SELECT nkey, nvalue FROM %s", quoteIdentifier(string(bucket)))
}

func getQry(bucket []byte) string {
	return fmt.Sprintf("SELECT nvalue FROM %s WHERE nkey = $1;", quoteIdentifier(string(bucket)))
}

func getQryForUpdate(bucket []byte) string {
	return fmt.Sprintf("SELECT nvalue FROM %s WHERE nkey = $1 FOR UPDATE;", quoteIdentifier(string(bucket)))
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
// storage preflight. Classic SQL CRLs retain their own value contract.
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
		query = fmt.Sprintf("SELECT substring(nvalue from 1 for %d) FROM %s WHERE nkey = $1 FOR UPDATE",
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
	return fmt.Sprintf("INSERT INTO %s (nkey, nvalue) VALUES ($1, $2) ON CONFLICT (nkey) DO UPDATE SET nvalue = excluded.nvalue;", quoteIdentifier(string(bucket)))
}

func insertIfAbsentQry(bucket []byte) string {
	return fmt.Sprintf("INSERT INTO %s (nkey, nvalue) VALUES ($1, $2) ON CONFLICT (nkey) DO NOTHING;", quoteIdentifier(string(bucket)))
}

func delQry(bucket []byte) string {
	return fmt.Sprintf("DELETE FROM %s WHERE nkey = $1;", quoteIdentifier(string(bucket)))
}

func createTableQry(bucket []byte) string {
	return fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey));", quoteIdentifier(string(bucket)))
}

func deleteTableQry(bucket []byte) string {
	return fmt.Sprintf("DROP TABLE %s;", quoteIdentifier(string(bucket)))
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
	_, err := db.db.ExecContext(ctx, insertUpdateQry(bucket), key, value)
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
	rows, err := db.db.QueryContext(ctx, getAllQry(bucket))
	if err != nil {
		estr := err.Error()
		if strings.Contains(estr, "(SQLSTATE 42P01)") {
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
	err := db.db.QueryRowContext(ctx,
		"SELECT to_regclass($1) IS NOT NULL",
		quoteIdentifier(string(bucket))).Scan(&found)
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
		SELECT 1 FROM pg_tables WHERE schemaname = current_schema())`).Scan(&found)
	if err != nil {
		return false, errors.Wrap(err, "failed to inspect PostgreSQL schema")
	}
	return found, nil
}

// CmpAndSwap modifies the value at the given bucket and key (to newValue)
// only if the existing (current) value matches oldValue.
func (db *DB) CmpAndSwap(bucket, key, oldValue, newValue []byte) ([]byte, bool, error) {
	ctx, cancel := db.operationContext()
	defer cancel()
	var value []byte
	var swapped bool
	var err error
	err = retrySerialization(func() (error, bool) {
		var retry bool
		value, swapped, err, retry = db.cmpAndSwapOnce(ctx, bucket, key, oldValue, newValue)
		return err, retry
	})
	if err != nil {
		return nil, false, err
	}
	return value, swapped, nil
}

func (db *DB) cmpAndSwapOnce(ctx context.Context, bucket, key, oldValue, newValue []byte) ([]byte, bool, error, bool) {
	sqlTx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, errors.WithStack(err), false
	}

	val, swapped, err := db.cmpAndSwap(ctx, sqlTx, bucket, key, oldValue, newValue)
	switch {
	case err != nil:
		if rollbackErr := sqlTx.Rollback(); rollbackErr != nil {
			return nil, false, fmt.Errorf("CmpAndSwap transaction on %s/%s failed: %w; rollback failed: %v", bucket, key, err, rollbackErr), false
		}
		return nil, false, err, isSerializationFailure(err)
	case swapped:
		if err := sqlTx.Commit(); err != nil {
			if isSerializationFailure(err) {
				return nil, false, errors.Wrap(err, "PostgreSQL transaction rejected at commit"), true
			}
			return nil, false, errors.Wrap(err, "PostgreSQL commit failed; outcome may be uncertain"), false
		}
		return val, swapped, nil, false
	default:
		if err := sqlTx.Rollback(); err != nil {
			return nil, false, errors.Wrapf(err, "failed to rollback read-only CmpAndSwap transaction on %s/%s", bucket, key), false
		}
		return val, swapped, nil, false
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
	current, err := db.readForUpdate(ctx, sqlTx, bucket, key)

	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		if oldValue != nil {
			return nil, false, nil
		}
		result, err := sqlTx.ExecContext(ctx, insertIfAbsentQry(bucket), key, newValue)
		if err != nil {
			return nil, false, errors.Wrap(err, "failed to conditionally set database key")
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return nil, false, errors.Wrap(err, "failed to determine conditional insert result")
		}
		if inserted == 1 {
			return newValue, true, nil
		}
		if inserted == 0 {
			// The conflicting row may not be visible in this transaction's
			// snapshot. Do not report a successful swap or an absent row.
			return nil, false, nil
		}
		return nil, false, errors.New("unexpected conditional insert row count")
	}
	if oldValue == nil || current == nil || !bytes.Equal(current, oldValue) {
		return current, false, nil
	}

	if _, err = sqlTx.ExecContext(ctx, insertUpdateQry(bucket), key, newValue); err != nil {
		return nil, false, errors.Wrapf(err, "failed to set %s/%s", bucket, key)
	}
	return newValue, true, nil
}

// A retry starts a new transaction and replays every operation. The bound
// prevents sustained contention from retaining a caller indefinitely.
const maxSerializationAttempts = 16

func isSerializationFailure(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40001"
}

func serializationRetryDelay(attempt int) time.Duration {
	window := time.Millisecond << min(attempt, 5)
	return window/2 + time.Duration(rand.Int63n(int64(window/2)+1))
}

// Update performs multiple commands on one read-write transaction.
func (db *DB) Update(tx *database.Tx) error {
	ctx, cancel := db.operationContext()
	defer cancel()
	err := retrySerialization(func() (error, bool) {
		// Results from an aborted attempt must not be visible as final results.
		for _, operation := range tx.Operations {
			operation.Result = nil
			operation.Swapped = false
		}
		return db.updateOnce(ctx, tx)
	})
	if err != nil {
		for _, operation := range tx.Operations {
			operation.Result = nil
			operation.Swapped = false
		}
	}
	return err
}

func retrySerialization(operation func() (error, bool)) error {
	for attempt := 0; attempt < maxSerializationAttempts; attempt++ {
		err, retry := operation()
		if err == nil || !retry {
			return err
		}
		if attempt == maxSerializationAttempts-1 {
			return errors.Wrap(err, "serialization retry limit exhausted")
		}
		time.Sleep(serializationRetryDelay(attempt))
	}
	return errors.New("serialization retry loop did not execute")
}

func (db *DB) updateOnce(ctx context.Context, tx *database.Tx) (error, bool) {
	sqlTx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return stderrors.Join(database.ErrTransactionNotStarted, errors.WithStack(err)), false
	}
	return db.updateOnSQLTx(ctx, tx, sqlTx)
}

func (db *DB) updateOnSQLTx(ctx context.Context, tx *database.Tx,
	sqlTx *sql.Tx,
) (error, bool) {
	return db.updateOnSQLTxWithCancellation(ctx, ctx, tx, sqlTx)
}

// updateOnSQLTxWithCancellation separates a pinned session's bounded native
// requests from cooperative request cancellation. Cancellation is observed
// between requests and before commit, without discarding the owning connection.
func (db *DB) updateOnSQLTxWithCancellation(ctx, request context.Context, tx *database.Tx,
	sqlTx *sql.Tx,
) (error, bool) {
	rollback := func(err error) (error, bool) {
		if rollbackErr := sqlTx.Rollback(); rollbackErr != nil {
			return fmt.Errorf("UPDATE failed: %w; rollback failed: %v", err, rollbackErr), false
		}
		return errors.Wrap(err, "UPDATE failed"), isSerializationFailure(err)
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
				if strings.Contains(estr, "(SQLSTATE 42P01)") {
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
			if _, err = sqlTx.ExecContext(ctx, insertUpdateQry(q.Bucket), q.Key, q.Value); err != nil {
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
					q.Key, q.Value)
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
			var now time.Time
			if err := sqlTx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
				return rollback(errors.Wrap(err, "PostgreSQL transaction clock read failed"))
			}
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
		if isSerializationFailure(err) {
			// PostgreSQL's explicit 40001 response means the transaction aborted.
			return errors.Wrap(err, "UPDATE commit rejected by PostgreSQL"), true
		}
		return errors.Wrap(err, "UPDATE commit failed; outcome may be uncertain"), false
	}
	return nil, false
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
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) &&
			(pgErr.Code == "23505" || pgErr.Code == "42P07" || pgErr.Code == "42710") {
			// CREATE TABLE IF NOT EXISTS can race on PostgreSQL catalog indexes.
			// Accept the concurrent creator only if its committed schema is valid.
			if verifyErr := db.verifyTable(ctx, bucket); verifyErr == nil {
				return nil
			}
		}
		return errors.Wrapf(err, "failed to create table %s", bucket)
	}
	return db.verifyTable(ctx, bucket)
}

// verifyTable checks the columns and unique key required by ON CONFLICT.
func (db *DB) verifyTable(ctx context.Context, bucket []byte) error {
	identifier := quoteIdentifier(string(bucket))
	var persistence string
	err := db.db.QueryRowContext(ctx, `SELECT relpersistence FROM pg_class
		WHERE oid = to_regclass($1)`, identifier).Scan(&persistence)
	if err != nil {
		return errors.Wrapf(err, "failed to inspect persistence of table %s", bucket)
	}
	if persistence != "p" {
		return errors.Errorf("incompatible SQL table %s: permanent table is required", bucket)
	}
	var columns, keyColumns, valueColumns int
	err = db.db.QueryRowContext(ctx, `SELECT count(*),
		count(*) FILTER (WHERE attname = 'nkey' AND atttypid = 'bytea'::regtype AND attnotnull),
		count(*) FILTER (WHERE attname = 'nvalue' AND atttypid = 'bytea'::regtype AND NOT attnotnull)
		FROM pg_attribute
		WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped`, identifier).
		Scan(&columns, &keyColumns, &valueColumns)
	if err != nil {
		return errors.Wrapf(err, "failed to inspect table %s", bucket)
	}
	if columns != 2 || keyColumns != 1 || valueColumns != 1 {
		return errors.Errorf("incompatible SQL table %s: unexpected columns", bucket)
	}
	var primaryKeys int
	err = db.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_index i
		JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attname = 'nkey'
		WHERE i.indrelid = to_regclass($1) AND i.indisprimary AND i.indisvalid
		AND i.indnkeyatts = 1 AND i.indkey[0] = a.attnum`, identifier).Scan(&primaryKeys)
	if err != nil {
		return errors.Wrapf(err, "failed to inspect primary key of table %s", bucket)
	}
	if primaryKeys != 1 {
		return errors.Errorf("incompatible SQL table %s: primary key on nkey is required", bucket)
	}
	return nil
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
		if strings.Contains(estr, "(SQLSTATE 42P01)") {
			return errors.Wrapf(database.ErrNotFound, "%s", estr)
		}
		return errors.Wrapf(err, "failed to delete table %s", bucket)
	}
	return nil
}
