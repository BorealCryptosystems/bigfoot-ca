package nosql

import (
	"strings"

	"github.com/pkg/errors"
	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"
)

// Option is just a wrapper over database.Option.
type Option = database.Option

// DB is just a wrapper over database.DB.
type DB = database.DB

// Compactor in an interface implemented by those databases that can run a value
// log garbage collector like badger.
type Compactor interface {
	Compact(discardRatio float64) error
}

var (
	// WithFileOptions configures supported file-backed drivers.
	WithFileOptions = database.WithFileOptions
	// WithValueDir is a wrapper over database.WithValueDir.
	WithValueDir = database.WithValueDir
	// WithDatabase is a wrapper over database.WithDatabase.
	WithDatabase = database.WithDatabase
	// WithMaxOpenConns configures the connection limit inside a shared driver.
	WithMaxOpenConns = database.WithMaxOpenConns
	// WithSQLOperationTimeout bounds each SQL operation and pool wait.
	WithSQLOperationTimeout = database.WithSQLOperationTimeout
	// WithSQLSchemaValidationOnly keeps SQL service connections DML-only.
	WithSQLSchemaValidationOnly = database.WithSQLSchemaValidationOnly
	// WithBadgerFileLoadingMode is a wrapper over database.WithBadgerFileLoadingMode.
	WithBadgerFileLoadingMode = database.WithBadgerFileLoadingMode
	// IsErrNotFound is a wrapper over database.IsErrNotFound.
	IsErrNotFound = database.IsErrNotFound
	// IsErrOpNotSupported is a wrapper over database.IsErrOpNotSupported.
	IsErrOpNotSupported = database.IsErrOpNotSupported

	// Available db driver types. //

	// BadgerDriver indicates the default Badger database - currently Badger V1.
	BadgerDriver = "badger"
	// BadgerV1Driver explicitly selects the Badger V1 driver.
	BadgerV1Driver = "badgerv1"
	// BadgerV2Driver explicitly selects the Badger V2 driver.
	BadgerV2Driver = "badgerv2"
	// BBoltDriver indicates the default BBolt database.
	BBoltDriver = "bbolt"
	// MySQLDriver indicates the default MySQL database.
	MySQLDriver = "mysql"
	// PostgreSQLDriver indicates the default PostgreSQL database.
	PostgreSQLDriver = "postgresql"

	// Badger FileLoadingMode

	// BadgerMemoryMap indicates the MemoryMap FileLoadingMode option.
	BadgerMemoryMap = database.BadgerMemoryMap
	// BadgerFileIO indicates the FileIO FileLoadingMode option.
	BadgerFileIO = database.BadgerFileIO
)

// CanonicalDriver resolves a configured driver name and its aliases without
// opening a store. Unknown or omitted drivers fail. The name may bind a stored
// configuration to its owner; it does not establish identity of on-disk data.
func CanonicalDriver(driver string) (string, error) {
	if _, err := DriverScope(driver); err != nil {
		return "", err
	}
	name := strings.ToLower(driver)
	if name == BadgerDriver {
		return BadgerV1Driver, nil
	}
	return name, nil
}

// DriverScope reports the transaction ownership boundary declared by a compiled
// driver without opening a store or contacting a service. It is not a health
// check, authorization, or acquired lock. Unknown and omitted drivers fail.
func DriverScope(driver string) (database.TransactionScope, error) {
	db, err := newDriver(driver)
	if err != nil {
		return database.UnavailableTransactions, err
	}
	scope := database.ScopeOf(db)
	if scope == database.UnavailableTransactions {
		return scope, errors.Wrapf(database.ErrOpNotSupported, "transaction capabilities unavailable for database %s", driver)
	}
	return scope, nil
}

// New returns a database with the given driver.
func New(driver, dataSourceName string, opt ...Option) (db database.DB, err error) {
	db, err = newDriver(driver)
	if err != nil {
		return nil, err
	}
	err = db.Open(dataSourceName, opt...)
	return
}

func newDriver(driver string) (db database.DB, err error) {
	switch strings.ToLower(driver) {
	case BadgerDriver, BadgerV1Driver:
		db = &badgerV1.DB{}
	case BadgerV2Driver:
		db = &badgerV2.DB{}
	case BBoltDriver:
		db = &bolt.DB{}
	case MySQLDriver:
		db = &mysql.DB{}
	case PostgreSQLDriver:
		db = &postgresql.DB{}
	default:
		return nil, errors.Errorf("%s database not supported", driver)
	}
	return db, nil
}
