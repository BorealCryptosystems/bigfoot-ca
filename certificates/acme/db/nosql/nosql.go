package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/randutil"
	"github.com/pkg/errors"
	nosqlDB "github.com/smallstep/nosql"
	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
)

var (
	accountTable                              = []byte("acme_accounts")
	accountByKeyIDTable                       = []byte("acme_keyID_accountID_index")
	authzTable                                = []byte("acme_authzs")
	popAuthzNameIndexTable                    = []byte("acme_pop_authz_name_index")
	challengeTable                            = []byte("acme_challenges")
	nonceTable                                = []byte("nonces")
	orderTable                                = []byte("acme_orders")
	classicFinalizationTable                  = []byte("acme_classic_finalization")
	ordersByAccountIDTable                    = []byte("acme_account_orders_index")
	certTable                                 = []byte("acme_certs")
	certBySerialTable                         = []byte("acme_serial_certs_index")
	externalAccountKeyTable                   = []byte("acme_external_account_keys")
	externalAccountKeyIDsByReferenceTable     = []byte("acme_external_account_keyID_reference_index")
	externalAccountKeyIDsByProvisionerIDTable = []byte("acme_external_account_keyID_provisionerID_index")
	wireDpopTokenTable                        = []byte("wire_acme_dpop_token")
	wireOidcTokenTable                        = []byte("wire_acme_oidc_token")
	mtcLifecycleReplayTable                   = []byte("acme_mtc_lifecycle_replay")
	popActiveTable                            = []byte("acme_pop_active")
	popAccountActiveTable                     = []byte("acme_pop_account_active")
	popMetadataTable                          = []byte("acme_pop_metadata")
	popTraceTable                             = []byte("acme_pop_trace")
	popTraceDERTable                          = []byte("acme_pop_trace_der")
)

// DB is a struct that implements the AcmeDB interface.
type DB struct {
	db                       nosqlDB.DB
	accountKeyRollover       bool
	sqlShared                bool
	accountMu                sync.Mutex
	authzIndexMu             sync.Mutex
	orderMu                  sync.Mutex
	mtcLifecycleSupported    bool
	mtcLifecycleReplayLimit  int
	popMu                    sync.Mutex
	popSQLObservedGeneration []byte
	popCapacity              int
	popAccountCapacity       int
	popOrderBytes            int
	popSQLConflictRetries    int
	popSupported             bool
	popReady                 bool
	popStarted               bool
	popPoisoned              bool
	popFinalizers            map[string]string
}

// SetMTCLifecycleReplayLimit selects a positive, operator-configured maximum
// for persistent old-key proof identifiers. It is called before the MTC CA
// starts serving requests. Existing state beyond the limit fails closed.
func (db *DB) SetMTCLifecycleReplayLimit(limit int) error {
	if db == nil || !db.mtcLifecycleSupported || limit <= 0 {
		return errors.New("invalid MTC lifecycle replay capacity")
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	entries, err := db.db.List(mtcLifecycleReplayTable)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	active := 0
	tx := new(database.Tx)
	for _, entry := range entries {
		var previous mtcLifecycleReplay
		if entry == nil || len(entry.Key) != sha256.Size ||
			json.Unmarshal(entry.Value, &previous) != nil ||
			previous.OrderID == "" || previous.ExpiresAt.IsZero() {
			return errors.New("MTC lifecycle replay state is corrupt")
		}
		if now.Before(previous.ExpiresAt) {
			active++
		} else {
			tx.Del(mtcLifecycleReplayTable, entry.Key)
		}
	}
	if active > limit {
		return errors.New("MTC lifecycle replay state exceeds configured capacity")
	}
	if len(entries) != active {
		if err := db.db.Update(tx); err != nil {
			return err
		}
	}
	db.mtcLifecycleReplayLimit = limit
	return nil
}

// TableNames returns every ACME table that can carry durable authority state.
func TableNames() [][]byte {
	return [][]byte{accountTable, accountByKeyIDTable, authzTable,
		popAuthzNameIndexTable,
		challengeTable, nonceTable, orderTable, classicFinalizationTable,
		ordersByAccountIDTable,
		certTable, certBySerialTable, externalAccountKeyTable,
		externalAccountKeyIDsByReferenceTable, externalAccountKeyIDsByProvisionerIDTable,
		wireDpopTokenTable, wireOidcTokenTable, mtcLifecycleReplayTable,
		popActiveTable, popAccountActiveTable, popMetadataTable,
		popTraceTable, popTraceDERTable,
	}
}

// New configures and returns a new ACME DB backend implemented using a nosql DB.
func New(db nosqlDB.DB) (*DB, error) {
	tables := TableNames()
	for _, b := range tables {
		if err := db.CreateTable(b); err != nil {
			return nil, errors.Wrapf(err, "error creating table %s", string(b))
		}
	}
	_, isBolt := db.(*bolt.DB)
	_, isBadgerV2 := db.(*badgerV2.DB)
	_, isBadgerV1 := db.(*badgerV1.DB)
	rolloverSupported := isBolt || isBadgerV2
	sqlShared := false
	if wrapped, ok := db.(interface{ SQLSchemaValidationOnly() bool }); ok {
		sqlShared = wrapped.SQLSchemaValidationOnly()
		rolloverSupported = rolloverSupported || sqlShared
	}
	if wrapped, ok := db.(interface{ ACMEAccountKeyRolloverSupported() bool }); ok {
		rolloverSupported = wrapped.ACMEAccountKeyRolloverSupported() || sqlShared
	}
	lifecycleSupported := isBolt || isBadgerV1 || isBadgerV2
	if wrapped, ok := db.(interface{ ACMEMTCLifecycleSupported() bool }); ok {
		lifecycleSupported = wrapped.ACMEMTCLifecycleSupported()
	}
	popSupported := isBolt || isBadgerV1 || isBadgerV2
	if wrapped, ok := db.(interface{ ACMEPoPSupported() bool }); ok {
		popSupported = wrapped.ACMEPoPSupported()
	}
	return &DB{
		db:                    db,
		accountKeyRollover:    rolloverSupported,
		sqlShared:             sqlShared,
		mtcLifecycleSupported: lifecycleSupported,
		popSupported:          popSupported,
	}, nil
}

// save writes the new data to the database, overwriting the old data if it
// existed.
func (db *DB) save(_ context.Context, id string, nu, old any, typ string, table []byte) error {
	var (
		err  error
		newB []byte
	)
	if nu == nil {
		newB = nil
	} else {
		newB, err = json.Marshal(nu)
		if err != nil {
			return errors.Wrapf(err, "error marshaling acme type: %s, value: %v", typ, nu)
		}
	}
	var oldB []byte
	if old == nil {
		oldB = nil
	} else {
		oldB, err = json.Marshal(old)
		if err != nil {
			return errors.Wrapf(err, "error marshaling acme type: %s, value: %v", typ, old)
		}
	}

	_, swapped, err := db.db.CmpAndSwap(table, []byte(id), oldB, newB)
	switch {
	case err != nil:
		return errors.Wrapf(err, "error saving acme %s", typ)
	case !swapped:
		return errors.Errorf("error saving acme %s; changed since last read", typ)
	default:
		return nil
	}
}

var idLen = 32

func randID() (val string, err error) {
	val, err = randutil.Alphanumeric(idLen)
	if err != nil {
		return "", errors.Wrap(err, "error generating random alphanumeric ID")
	}
	return val, nil
}

// Clock that returns time in UTC rounded to seconds.
type Clock struct{}

// Now returns the UTC time rounded to seconds.
func (c *Clock) Now() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

var clock = new(Clock)
