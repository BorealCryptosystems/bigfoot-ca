package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrTransactionNotStarted means no batch operation was executed because
	// opening its native transaction failed. The underlying cause is retained.
	// This classification is not permission to retry an external effect.
	ErrTransactionNotStarted = errors.New("transaction did not start")
	// ErrNotFound is the type returned on DB implementations if an item does not
	// exist.
	ErrNotFound = errors.New("not found")
	// ErrOpNotSupported is the type returned on DB implementations if an operation
	// is not supported.
	ErrOpNotSupported = errors.New("operation not supported")
	// ErrCompareFailed means a transaction precondition was not satisfied and
	// none of its writes were committed.
	ErrCompareFailed = errors.New("transaction comparison failed")
	// ErrTransactionConflict means a concurrent update invalidated the read
	// snapshot before commit. No writes from this transaction were committed.
	// It is not a retry grant for an effectful operation outside the store.
	ErrTransactionConflict = errors.New("transaction snapshot conflicted")
	// ErrTimeConditionFailed means the SQL server clock did not satisfy a
	// transaction's strict time precondition. No writes were committed.
	ErrTimeConditionFailed = errors.New("transaction time condition failed")
)

// IsErrNotFound recognizes an absent key only when the error does not also
// report cancellation or timeout. The original causes remain inspectable with
// errors.Is; an interrupted read is not authoritative evidence of absence.
func IsErrNotFound(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return errors.Is(err, ErrNotFound) || errors.Is(err, sql.ErrNoRows)
}

// IsErrOpNotSupported returns true if the cause of the given error is ErrOpNotSupported.
func IsErrOpNotSupported(err error) bool {
	return errors.Is(err, ErrOpNotSupported)
}

// DefaultSQLOperationTimeout bounds a SQL operation when not configured.
const DefaultSQLOperationTimeout = 15 * time.Second

// Options are configuration options for the database.
type Options struct {
	File                    *FileOptions
	Database                string
	ValueDir                string
	BadgerFileLoadingMode   string
	MaxOpenConns            int
	SQLOperationTimeout     time.Duration
	SQLSchemaValidationOnly bool
}

// Option is the modifier type over Options.
type Option func(o *Options) error

// WithValueDir is a modifier that sets the ValueDir attribute of Options.
func WithValueDir(path string) Option {
	return func(o *Options) error {
		o.ValueDir = path
		return nil
	}
}

// WithDatabase is a modifier that sets the Database attribute of Options.
func WithDatabase(db string) Option {
	return func(o *Options) error {
		o.Database = db
		return nil
	}
}

// WithMaxOpenConns bounds the connections owned by a shared-store driver.
// Zero keeps its default unlimited pool. Negative values are invalid, and
// local drivers reject a nonzero limit before opening a file or directory.
func WithMaxOpenConns(limit int) Option {
	return func(o *Options) error {
		if limit < 0 {
			return fmt.Errorf("maxOpenConns cannot be negative")
		}
		o.MaxOpenConns = limit
		return nil
	}
}

// WithSQLOperationTimeout bounds SQL work, including connection-pool waits.
// It has no effect on local database drivers.
func WithSQLOperationTimeout(timeout time.Duration) Option {
	return func(o *Options) error {
		if timeout <= 0 {
			return fmt.Errorf("SQL operation timeout must be positive")
		}
		o.SQLOperationTimeout = timeout
		return nil
	}
}

// WithSQLSchemaValidationOnly prevents SQL drivers from creating or dropping
// databases and tables. CreateTable then verifies an existing table.
func WithSQLSchemaValidationOnly() Option {
	return func(o *Options) error {
		o.SQLSchemaValidationOnly = true
		return nil
	}
}

// WithBadgerFileLoadingMode is a modifier that sets the ValueLogLoadingMode
// of Badger db.
func WithBadgerFileLoadingMode(mode string) Option {
	return func(o *Options) error {
		o.BadgerFileLoadingMode = mode
		return nil
	}
}

// DB is a interface to be implemented by the databases.
type DB interface {
	// Open opens the database available with the given options.
	Open(dataSourceName string, opt ...Option) error
	// Close closes the current database.
	Close() error
	// Get returns the value stored in the given table/bucket and key.
	Get(bucket, key []byte) (ret []byte, err error)
	// Set sets the given value in the given table/bucket and key.
	Set(bucket, key, value []byte) error
	// CmpAndSwap swaps the value at the given bucket and key if the current
	// value matches oldValue. A nil oldValue requires an absent key; an empty
	// non-nil oldValue requires a present key with an empty value. Returns
	// 'true' if the swap was successful and 'false' otherwise.
	CmpAndSwap(bucket, key, oldValue, newValue []byte) ([]byte, bool, error)
	// Del deletes the data in the given table/bucket and key.
	Del(bucket, key []byte) error
	// List returns a list of all the entries in a given table/bucket.
	List(bucket []byte) ([]*Entry, error)
	// Update performs a transaction with multiple read-write commands.
	Update(tx *Tx) error
	// CreateTable creates a table or a bucket in the database.
	CreateTable(bucket []byte) error
	// DeleteTable deletes a table or a bucket in the database.
	DeleteTable(bucket []byte) error
}

// Badger FileLoadingMode constants.
const (
	BadgerMemoryMap = "mmap"
	BadgerFileIO    = "fileio"
)

// TxCmd is the type used to represent database command and operations.
type TxCmd int

const (
	// CreateTable on a TxEntry will represent the creation of a table or
	// bucket on the database.
	CreateTable TxCmd = iota
	// DeleteTable on a TxEntry will represent the deletion of a table or
	// bucket on the database.
	DeleteTable
	// Get on a TxEntry will represent a command to retrieve data from the
	// database.
	Get
	// Set on a TxEntry will represent a command to write data on the
	// database.
	Set
	// Delete on a TxEntry represent a command to delete data on the database.
	Delete
	// CmpAndSwap on a TxEntry will represent a compare and swap operation on
	// the database. It will compare the value read and change it if it's
	// different. The TxEntry will contain the value read.
	CmpAndSwap
	// CmpOrRollback compares the stored value with the expected value and
	// fails the transaction on mismatch. Nil expects an absent key; an empty
	// non-nil value expects a present key with an empty value.
	CmpOrRollback
	// BeforeServerTime checks the SQL server clock within a transaction,
	// after preceding row comparisons have acquired their locks.
	BeforeServerTime
	// AtOrAfterServerTime checks the SQL server clock within a transaction,
	// after preceding row comparisons have acquired their locks.
	AtOrAfterServerTime
	// ServerTimeWindow checks one authoritative clock reading against both
	// signed validity bounds and the contemporaneous local clock.
	ServerTimeWindow
)

// String implements the fmt.Stringer interface on TxCmd.
func (o TxCmd) String() string {
	switch o {
	case CreateTable:
		return "create-table"
	case DeleteTable:
		return "delete-table"
	case Get:
		return "read"
	case Set:
		return "write"
	case Delete:
		return "delete"
	case CmpAndSwap:
		return "compare-and-swap"
	case CmpOrRollback:
		return "compare-and-rollback"
	case BeforeServerTime:
		return "before-server-time"
	case AtOrAfterServerTime:
		return "at-or-after-server-time"
	case ServerTimeWindow:
		return "server-time-window"
	default:
		return fmt.Sprintf("unknown(%d)", o)
	}
}

// Tx represents a transaction and it's list of multiple TxEntry. Each TxEntry
// represents a read or write operation on the database.
type Tx struct {
	Operations []*TxEntry
}

// CreateTable adds a new create query to the transaction.
func (tx *Tx) CreateTable(bucket []byte) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Bucket: bucket,
		Cmd:    CreateTable,
	})
}

// DeleteTable adds a new create query to the transaction.
func (tx *Tx) DeleteTable(bucket []byte) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Bucket: bucket,
		Cmd:    DeleteTable,
	})
}

// Get adds a new read query to the transaction.
func (tx *Tx) Get(bucket, key []byte) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Bucket: bucket,
		Key:    key,
		Cmd:    Get,
	})
}

// Set adds a new write query to the transaction.
func (tx *Tx) Set(bucket, key, value []byte) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Bucket: bucket,
		Key:    key,
		Value:  value,
		Cmd:    Set,
	})
}

// Del adds a new delete query to the transaction.
func (tx *Tx) Del(bucket, key []byte) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Bucket: bucket,
		Key:    key,
		Cmd:    Delete,
	})
}

// Cas adds a new compare-and-swap query to the transaction.
func (tx *Tx) Cas(bucket, key, value []byte) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Bucket: bucket,
		Key:    key,
		Value:  value,
		Cmd:    CmpAndSwap,
	})
}

// Cmp adds a new compare-or-rollback query to the transaction.
func (tx *Tx) Cmp(bucket, key, value []byte) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Bucket: bucket,
		Key:    key,
		Value:  value,
		Cmd:    CmpOrRollback,
	})
}

// AssertServerTimeWindow samples time after preceding comparisons have locked
// their rows. No pre-lock timestamp may enter the skew calculation.
func (tx *Tx) AssertServerTimeWindow(start, end time.Time, skew time.Duration) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Cmd:          ServerTimeWindow,
		TimeStart:    start,
		TimeBoundary: end,
		MaxClockSkew: skew,
	})
}

// TimeCondition holds for one server reading bracketed by local samples.
// Require the full uncertainty interval to fit within the allowed skew.
// Both clocks must also remain within the half-open validity window.
func (q *TxEntry) TimeCondition(before, server, after time.Time) bool {
	if server.IsZero() || q.TimeBoundary.IsZero() {
		return false
	}
	switch q.Cmd {
	case BeforeServerTime:
		return server.Before(q.TimeBoundary)
	case AtOrAfterServerTime:
		return !server.Before(q.TimeBoundary)
	case ServerTimeWindow:
		// Strip the monotonic component to detect a wall-clock reversal.
		before, after = before.UTC(), after.UTC()
		if q.TimeStart.IsZero() || q.MaxClockSkew <= 0 || after.Before(before) || before.IsZero() {
			return false
		}
		return !before.Before(q.TimeStart) && after.Before(q.TimeBoundary) &&
			!server.Before(q.TimeStart) && server.Before(q.TimeBoundary) &&
			!server.Before(after.Add(-q.MaxClockSkew)) && !server.After(before.Add(q.MaxClockSkew))
	default:
		return false
	}
}

// AssertBeforeServerTime requires the SQL server clock to be strictly before
// deadline. It must follow all comparisons that protect the decision and
// precede the first write. Local drivers reject this SQL-only operation.
func (tx *Tx) AssertBeforeServerTime(deadline time.Time) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Cmd:          BeforeServerTime,
		TimeBoundary: deadline,
	})
}

// AssertAtOrAfterServerTime requires the SQL server clock to be at or after
// deadline. It must follow all comparisons protecting the decision and
// precede the first write. Local drivers reject this SQL-only operation.
func (tx *Tx) AssertAtOrAfterServerTime(deadline time.Time) {
	tx.Operations = append(tx.Operations, &TxEntry{
		Cmd:          AtOrAfterServerTime,
		TimeBoundary: deadline,
	})
}

// TxEntry is the base elements for the transactions, a TxEntry is a read or
// write operation on the database.
type TxEntry struct {
	Bucket       []byte
	Key          []byte
	Value        []byte
	CmpValue     []byte
	TimeBoundary time.Time
	TimeStart    time.Time
	MaxClockSkew time.Duration
	// Where the result of Get or CmpAndSwap txns is stored.
	Result  []byte
	Cmd     TxCmd
	Swapped bool
}

// Entry is the return value for list commands.
type Entry struct {
	Bucket []byte
	Key    []byte
	Value  []byte
}
