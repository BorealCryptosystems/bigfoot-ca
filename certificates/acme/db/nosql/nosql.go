package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/randutil"
	"github.com/pkg/errors"
	nosqlDB "github.com/smallstep/nosql"
	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
)

var (
	accountTable                              = []byte("acme_accounts")
	accountByKeyIDTable                       = []byte("acme_keyID_accountID_index")
	authzTable                                = []byte("acme_authzs")
	popAuthzNameIndexTable                    = []byte("acme_pop_authz_name_index")
	challengeTable                            = []byte("acme_challenges")
	nonceTable                                = []byte("nonces")
	orderCoreV3Table                          = []byte("acme_order_core_v3")
	orderStateV3Table                         = []byte("acme_order_state_v3")
	orderLifecycleV3Table                     = []byte("acme_order_lifecycle_v3")
	orderProblemV3Table                       = []byte("acme_order_problem_v3")
	accountOrderPageV3Table                   = []byte("acme_account_order_page_v3")
	authorizationOrderV3Table                 = []byte("acme_authz_order_v3")
	orderV3MetaTable                          = []byte("acme_order_schema_v3")
	orderV3AccountQuotaTable                  = []byte("acme_order_account_quota_v3")
	orderV3ProofReservationTable              = []byte("acme_order_proof_reservation_v3")
	orderV3ProvisionerRateTable               = []byte("acme_order_provisioner_rate_v3")
	orderReplacementTable                     = []byte("acme_order_replacements")
	classicFinalizationTable                  = []byte("acme_classic_finalization")
	classicFinalizationSerialTable            = []byte("acme_classic_finalization_serial")
	classicFinalizationResultTable            = []byte("acme_classic_finalization_result")
	classicFinalizationStartedTable           = []byte("classic_finalization_started_v1")
	classicFinalizationBarrierTable           = []byte("acme_classic_finalization_barrier")
	classicFinalizationOwnerTable             = []byte("acme_classic_finalization_owner")
	slhFinalizationTable                      = []byte("acme_slh_finalization")
	slhFinalizationSerialTable                = []byte("acme_slh_finalization_serial")
	slhFinalizationResultTable                = []byte("acme_slh_finalization_result")
	slhProcessingResultIndexTable             = []byte("acme_slh_processing_result_v1")
	certTable                                 = []byte("acme_certs")
	certBySerialTable                         = []byte("acme_serial_certs_index")
	externalAccountKeyTable                   = []byte("acme_external_account_keys")
	externalAccountKeyByAccountIDTable        = []byte("acme_external_account_key_account_index")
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
	slhFinalizationSupported bool
	accountMu                sync.Mutex
	authzIndexMu             sync.Mutex
	orderMu                  sync.Mutex
	orderListMu              sync.Mutex
	orderListSlots           chan struct{}
	offlineOrderMaintenance  bool
	classicSQLRuntimeMu      sync.Mutex
	classicSQLRuntimeOwner   ClassicSQLFinalizerOwner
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
	popRecoveryNotices       map[int]boundSlotNotices
	popFinalizers            map[string]string
}

// SetMTCLifecycleReplayLimit selects a positive, operator-configured maximum
// for persistent old-key proof identifiers. It is called before the MTC CA
// starts serving requests. Existing state beyond the limit fails closed.
func (db *DB) SetMTCLifecycleReplayLimit(limit int) error {
	if db == nil || !db.mtcLifecycleSupported || limit <= 0 {
		return errors.New("invalid MTC lifecycle replay capacity")
	}
	if db.sqlShared {
		if err := db.requireMTCSQLAuthorityFence(); err != nil {
			return err
		}
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	now, err := db.orderNow(context.Background())
	if err != nil {
		return err
	}
	active, err := db.countMTCLifecycleReplay(context.Background(),
		now, true)
	if err != nil {
		return err
	}
	if active > limit {
		return errors.New("MTC lifecycle replay state exceeds configured capacity")
	}
	db.mtcLifecycleReplayLimit = limit
	return nil
}

// TableNames returns every ACME table that can carry durable authority state.
func TableNames() [][]byte {
	return [][]byte{accountTable, accountByKeyIDTable, authzTable,
		popAuthzNameIndexTable,
		challengeTable, nonceTable, orderCoreV3Table,
		orderStateV3Table, orderLifecycleV3Table, orderProblemV3Table,
		accountOrderPageV3Table, authorizationOrderV3Table, orderV3MetaTable,
		orderV3AccountQuotaTable, orderV3ProofReservationTable,
		orderV3ProvisionerRateTable,
		orderReplacementTable, classicFinalizationTable,
		classicFinalizationSerialTable, classicFinalizationResultTable,
		classicFinalizationStartedTable,
		classicFinalizationBarrierTable, classicFinalizationOwnerTable,
		slhFinalizationTable, slhFinalizationSerialTable,
		slhFinalizationResultTable,
		slhProcessingResultIndexTable,
		certTable, certBySerialTable, externalAccountKeyTable,
		externalAccountKeyByAccountIDTable,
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
	return newWithExistingTables(db), nil
}

// newWithExistingTables only constructs the in-memory adapter. Offline
// diagnostics use it after checking the durable role and schema marker, so a
// read-only audit cannot create a missing table as a side effect.
func newWithExistingTables(db nosqlDB.DB) *DB {
	_, isBolt := db.(*bolt.DB)
	_, isBadgerV2 := db.(*badgerV2.DB)
	_, isBadgerV1 := db.(*badgerV1.DB)
	rolloverSupported := isBolt || isBadgerV1 || isBadgerV2
	sqlShared := false
	if shared, ok := db.(interface{ ACMETransactionalSQL() bool }); ok {
		sqlShared = shared.ACMETransactionalSQL()
	}
	if wrapped, ok := db.(interface{ SQLSchemaValidationOnly() bool }); ok {
		sqlShared = sqlShared || wrapped.SQLSchemaValidationOnly()
	}
	rolloverSupported = rolloverSupported || sqlShared
	if wrapped, ok := db.(interface{ ACMEAccountKeyRolloverSupported() bool }); ok {
		rolloverSupported = wrapped.ACMEAccountKeyRolloverSupported() || sqlShared
	}
	lifecycleSupported := isBolt || isBadgerV1 || isBadgerV2
	if wrapped, ok := db.(interface{ ACMEMTCLifecycleSupported() bool }); ok {
		lifecycleSupported = wrapped.ACMEMTCLifecycleSupported()
	}
	// SLH finalization requires the authority wrapper for identity checks.
	// Recognize its embedded driver without replacing the transaction handle.
	slhSupported := isBolt || isBadgerV1 || isBadgerV2 || sqlShared
	if shared, ok := db.(*authoritydb.DB); ok && shared != nil {
		switch shared.DB.(type) {
		case *bolt.DB, *badgerV1.DB, *badgerV2.DB:
			slhSupported = true
		}
	}
	popSupported := isBolt || isBadgerV1 || isBadgerV2 || sqlShared
	if wrapped, ok := db.(interface{ ACMEPoPSupported() bool }); ok {
		popSupported = wrapped.ACMEPoPSupported()
	}
	return &DB{
		db:                       db,
		accountKeyRollover:       rolloverSupported,
		sqlShared:                sqlShared,
		slhFinalizationSupported: slhSupported,
		mtcLifecycleSupported:    lifecycleSupported,
		orderListSlots:           make(chan struct{}, defaultOrderListConcurrency),
		popSupported:             popSupported,
	}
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
			return errors.Wrapf(err, "error marshaling acme type: %s", typ)
		}
	}
	var oldB []byte
	if old == nil {
		oldB = nil
	} else {
		oldB, err = json.Marshal(old)
		if err != nil {
			return errors.Wrapf(err, "error marshaling acme type: %s", typ)
		}
	}
	if bytes.Equal(table, externalAccountKeyTable) &&
		(len(newB) > maxEABRecordBytes || len(oldB) > maxEABRecordBytes) {
		return errors.New("EAB record capacity exceeded")
	}
	if (bytes.Equal(table, wireDpopTokenTable) ||
		bytes.Equal(table, wireOidcTokenTable)) &&
		(len(newB) > maxWireTokenRecordBytes ||
			len(oldB) > maxWireTokenRecordBytes) {
		return errors.New("Wire token capacity exceeded")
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
