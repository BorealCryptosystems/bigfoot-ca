package acme

import (
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/pkg/errors"
	"github.com/smallstep/nosql"
)

// ErrNotFound is an error that should be used by the acme.DB interface to
// indicate that an entity does not exist. For example, in the new-account
// endpoint, if GetAccountByKeyID returns ErrNotFound we will create the new
// account.
var ErrNotFound = errors.New("not found")

// ErrEABPolicyConflict indicates that an account policy changed after lookup.
var ErrEABPolicyConflict = errors.New("external account policy has changed")

// ErrEABReferenceExists is a definite refusal to allocate a second key for
// the same provisioner and reference. It is safe to report as a conflict.
var ErrEABReferenceExists = errors.New("external account key reference already exists")

// ErrClassicFinalizationUncertain leaves a processing order and its exclusive
// signing intent in place until the exact issuance outcome is reconciled.
var ErrClassicFinalizationUncertain = errors.New("classic signing outcome is uncertain; operator reconciliation is required")

// Account key rollover can fail before or after the stored key changes.
// These errors identify definite refusals; other storage errors may leave
// the client uncertain and require reconciliation with both keys.
var (
	ErrAccountKeyRolloverUnsupported = errors.New("account key rollover is unavailable for this database")
	ErrAccountKeyInactive            = errors.New("account is not active")
	ErrAccountKeyChanged             = errors.New("account key changed since request verification")
)

// AccountKeyConflictError identifies the account already using a proposed key.
type AccountKeyConflictError struct {
	AccountID string
	Location  string
}

func (e *AccountKeyConflictError) Error() string {
	return "new account key is already registered"
}

// IsErrNotFound returns true if the error is a "not found" error. Returns false
// otherwise.
func IsErrNotFound(err error) bool {
	return errors.Is(err, ErrNotFound) || nosql.IsErrNotFound(err)
}

// DB is the DB interface expected by the step-ca ACME API.
type DB interface {
	CreateAccount(ctx context.Context, acc *Account) error
	GetAccount(ctx context.Context, id string) (*Account, error)
	GetAccountByKeyID(ctx context.Context, kid string) (*Account, error)
	UpdateAccount(ctx context.Context, acc *Account) error

	CreateExternalAccountKey(ctx context.Context, provisionerID, reference string) (*ExternalAccountKey, error)
	GetExternalAccountKey(ctx context.Context, provisionerID, keyID string) (*ExternalAccountKey, error)
	GetExternalAccountKeys(ctx context.Context, provisionerID, cursor string, limit int) ([]*ExternalAccountKey, string, error)
	GetExternalAccountKeyByReference(ctx context.Context, provisionerID, reference string) (*ExternalAccountKey, error)
	GetExternalAccountKeyByAccountID(ctx context.Context, provisionerID, accountID string) (*ExternalAccountKey, error)
	DeleteExternalAccountKey(ctx context.Context, provisionerID, keyID string) error
	UpdateExternalAccountKey(ctx context.Context, provisionerID string, eak *ExternalAccountKey) error

	CreateNonce(ctx context.Context) (Nonce, error)
	DeleteNonce(ctx context.Context, nonce Nonce) error

	CreateAuthorization(ctx context.Context, az *Authorization) error
	GetAuthorization(ctx context.Context, id string) (*Authorization, error)
	UpdateAuthorization(ctx context.Context, az *Authorization) error
	GetAuthorizationsByAccountID(ctx context.Context, accountID string) ([]*Authorization, error)

	CreateCertificate(ctx context.Context, cert *Certificate) error
	GetCertificate(ctx context.Context, id string) (*Certificate, error)
	GetCertificateBySerial(ctx context.Context, serial string) (*Certificate, error)

	CreateChallenge(ctx context.Context, ch *Challenge) error
	GetChallenge(ctx context.Context, id, authzID string) (*Challenge, error)
	UpdateChallenge(ctx context.Context, ch *Challenge) error

	CreateOrder(ctx context.Context, o *Order) error
	GetOrder(ctx context.Context, id string) (*Order, error)
	GetOrdersByAccountID(ctx context.Context, accountID string) ([]string, error)
	UpdateOrder(ctx context.Context, o *Order) error
}

// BoundAccountStore creates an account and consumes its verified external
// account key in one conditional storage transaction. A provisioner requiring
// EAB must not use separate account and key writes.
type BoundAccountStore interface {
	CreateAccountWithEAB(ctx context.Context, account *Account,
		key *ExternalAccountKey) error
}

// AccountOrderPager reads a bounded page of orders for one authenticated
// account. The cursor is an exclusive storage key, never an account URL.
// Stores without a complete account-order index must return an error.
type AccountOrderPager interface {
	GetAccountOrderPage(ctx context.Context, accountID string, after []byte,
		limit int) (orderIDs []string, next []byte, err error)
}

// SQLFinalizationStore checks the durable classic ACME signing intent when a
// processing order is read or finalized. An uncertain result cannot authorize
// a second signing attempt.
type SQLFinalizationStore interface {
	SQLSharedFinalization() bool
	CheckClassicFinalization(ctx context.Context, orderID, accountID string,
		csrHash [32]byte) error
}

// ClassicSQLV3FinalizationStore binds a one-use native signing claim to the
// account, order, issuer and serial in SQL before any external effect.
type ClassicSQLV3FinalizationStore interface {
	ClassicSQLV3Active() (bool, error)
	ClassicSQLRuntimeOwner() (ClassicSQLFinalizerOwner, error)
	ReserveClassicSQLFinalizationV2(context.Context,
		ClassicSQLFinalizationIntent) (*Order, [32]byte, error)
	BeginClassicSQLSigning(context.Context,
		ClassicSQLFinalizationIntent, [32]byte) error
	AbortClassicSQLBeforeSigning(context.Context,
		ClassicSQLFinalizationIntent, [32]byte) (*Order, bool, error)
	RecordClassicSignedResult(context.Context, ClassicSQLSignedResult) error
	PublishClassicSQLSignedResult(context.Context, string) (*Order, error)
}

// ClassicLocalV3FinalizationStore uses the same one-use native signer hook
// with a separate embedded-store intent and terminal transaction.
type ClassicLocalV3FinalizationStore interface {
	ClassicLocalV3Active() (bool, error)
	ReserveClassicLocalFinalization(context.Context,
		ClassicLocalFinalizationIntent) (*Order, [32]byte, error)
	BeginClassicLocalSigning(context.Context,
		ClassicLocalFinalizationIntent, [32]byte) error
	AbortClassicLocalBeforeSigning(context.Context, string) (*Order, error)
	RecordClassicLocalSignedResult(context.Context, ClassicLocalSignedResult) error
	PublishClassicLocalSignedResult(context.Context, string) (*Order, error)
}

// SLHFinalizationStore persists one local ACME signing intent before invoking
// the SLH signer. A processing order does not acquire a second signing claim.
type SLHFinalizationStore interface {
	ReserveSLHFinalization(ctx context.Context,
		intent SLHFinalizationIntent) (*Order, error)
	BeginSLHSigning(ctx context.Context, intent SLHFinalizationIntent,
		certificateDataJSON []byte) error
	AbortSLHBeforeSigning(ctx context.Context,
		intent SLHFinalizationIntent) (*Order, error)
	RecordSLHSignedResult(ctx context.Context,
		intent SLHFinalizationIntent, cert *Certificate) error
	CompleteSLHFinalization(ctx context.Context,
		intent SLHFinalizationIntent, cert *Certificate) (*Order, error)
	GetSLHFinalizationIntent(ctx context.Context,
		orderID string) (SLHFinalizationIntent, error)
	CheckSLHFinalization(ctx context.Context,
		orderID, accountID string, csrHash [32]byte) error
}

// MTCOrderStore is implemented by stores that can reserve one deferred MTC
// issuance for an owned ACME order with a conditional, durable transition.
// A store without this capability cannot issue MTC orders.
type MTCOrderStore interface {
	ReserveMTCOrder(ctx context.Context, orderID, accountID, provisionerID string,
		binding MTCOrderBinding) (*Order, error)
	MarkMTCOrderProcessing(ctx context.Context, orderID, accountID, provisionerID string,
		binding MTCOrderBinding) (*Order, error)
	CompleteMTCOrder(ctx context.Context, orderID, accountID, provisionerID string,
		binding MTCOrderBinding, certificate *Certificate) (*Order, error)
}

// MTCFamilyOrderStore refreshes an owned family reservation. A closed journal
// with proven absence of append permits a terminal invalid order; an uncertain
// or submitted operation is preserved. This capability never submits an effect.
type MTCFamilyOrderStore interface {
	RefreshMTCFamilyOrder(ctx context.Context, orderID, accountID,
		provisionerID string) (*Order, error)
}

// MTCLifecycleOrderStore atomically consumes a proof identifier and records
// its exact order intent before the CA can append a new MTC log entry.
type MTCLifecycleOrderStore interface {
	ReserveMTCLifecycleOrder(ctx context.Context, orderID, accountID,
		provisionerID string, binding MTCOrderBinding,
		lifecycle MTCLifecycleBinding, jti string,
		expiresAt time.Time) (*Order, error)
}

// AccountKeyUpdater is implemented by ACME stores that support RFC 8555
// account key rollover. A store without it must refuse key-change requests.
type AccountKeyUpdater interface {
	UpdateAccountKey(ctx context.Context, accountID string, oldKey, newKey *jose.JSONWebKey) error
}

// WireDB is the interface used for operations on ACME Orders for Wire identifiers. This
// is not a general purpose interface, and it should only be used when Wire identifiers
// are enabled in the CA configuration. Currently it provides a runtime assertion only;
// not at compile time.
type WireDB interface {
	DB
	GetAllOrdersByAccountID(ctx context.Context, accountID string) ([]string, error)
	CreateDpopToken(ctx context.Context, orderID string, dpop map[string]any) error
	GetDpopToken(ctx context.Context, orderID string) (map[string]any, error)
	CreateOidcToken(ctx context.Context, orderID string, idToken map[string]any) error
	GetOidcToken(ctx context.Context, orderID string) (map[string]any, error)
}

// WireAuthorizationOrderResolver binds a Wire challenge to its exact order.
// A Wire store without this capability cannot safely attach challenge tokens.
type WireAuthorizationOrderResolver interface {
	ResolveOrderByAuthorization(ctx context.Context, authorizationID,
		challengeID, accountID, provisionerID string) (string, error)
}

// WireChallengeCompleter commits a verified Wire token and its challenge
// transition together. A Wire store without this operation cannot mark a
// challenge valid, because the token is needed during finalization.
type WireChallengeCompleter interface {
	CompleteWireChallenge(ctx context.Context, challenge *Challenge,
		provisionerID, orderID string, claims map[string]any) error
}

type dbKey struct{}

// NewDatabaseContext adds the given acme database to the context.
func NewDatabaseContext(ctx context.Context, db DB) context.Context {
	return context.WithValue(ctx, dbKey{}, db)
}

// DatabaseFromContext returns the current acme database from the given context.
func DatabaseFromContext(ctx context.Context) (db DB, ok bool) {
	db, ok = ctx.Value(dbKey{}).(DB)
	return
}

// MustDatabaseFromContext returns the current database from the given context.
// It will panic if it's not in the context.
func MustDatabaseFromContext(ctx context.Context) DB {
	var (
		db DB
		ok bool
	)
	if db, ok = DatabaseFromContext(ctx); !ok {
		panic("acme database is not in the context")
	}
	return db
}

// MockDB is an implementation of the DB interface that should only be used as
// a mock in tests.
type MockDB struct {
	MockCreateAccount        func(ctx context.Context, acc *Account) error
	MockCreateAccountWithEAB func(ctx context.Context, acc *Account, key *ExternalAccountKey) error
	MockGetAccount           func(ctx context.Context, id string) (*Account, error)
	MockGetAccountByKeyID    func(ctx context.Context, kid string) (*Account, error)
	MockUpdateAccount        func(ctx context.Context, acc *Account) error

	MockCreateExternalAccountKey         func(ctx context.Context, provisionerID, reference string) (*ExternalAccountKey, error)
	MockGetExternalAccountKey            func(ctx context.Context, provisionerID, keyID string) (*ExternalAccountKey, error)
	MockGetExternalAccountKeys           func(ctx context.Context, provisionerID, cursor string, limit int) ([]*ExternalAccountKey, string, error)
	MockGetExternalAccountKeyByReference func(ctx context.Context, provisionerID, reference string) (*ExternalAccountKey, error)
	MockGetExternalAccountKeyByAccountID func(ctx context.Context, provisionerID, accountID string) (*ExternalAccountKey, error)
	MockDeleteExternalAccountKey         func(ctx context.Context, provisionerID, keyID string) error
	MockUpdateExternalAccountKey         func(ctx context.Context, provisionerID string, eak *ExternalAccountKey) error

	MockCreateNonce func(ctx context.Context) (Nonce, error)
	MockDeleteNonce func(ctx context.Context, nonce Nonce) error

	MockCreateAuthorization          func(ctx context.Context, az *Authorization) error
	MockGetAuthorization             func(ctx context.Context, id string) (*Authorization, error)
	MockUpdateAuthorization          func(ctx context.Context, az *Authorization) error
	MockGetAuthorizationsByAccountID func(ctx context.Context, accountID string) ([]*Authorization, error)

	MockCreateCertificate      func(ctx context.Context, cert *Certificate) error
	MockGetCertificate         func(ctx context.Context, id string) (*Certificate, error)
	MockGetCertificateBySerial func(ctx context.Context, serial string) (*Certificate, error)

	MockCreateChallenge func(ctx context.Context, ch *Challenge) error
	MockGetChallenge    func(ctx context.Context, id, authzID string) (*Challenge, error)
	MockUpdateChallenge func(ctx context.Context, ch *Challenge) error

	MockCreateOrder          func(ctx context.Context, o *Order) error
	MockGetOrder             func(ctx context.Context, id string) (*Order, error)
	MockGetOrdersByAccountID func(ctx context.Context, accountID string) ([]string, error)
	MockUpdateOrder          func(ctx context.Context, o *Order) error

	MockRet1  any
	MockError error
}

// CreateAccountWithEAB mock.
func (m *MockDB) CreateAccountWithEAB(ctx context.Context, acc *Account,
	key *ExternalAccountKey,
) error {
	if m.MockCreateAccountWithEAB != nil {
		return m.MockCreateAccountWithEAB(ctx, acc, key)
	}
	return errors.New("atomic external account binding is unavailable")
}

// MockWireDB is an implementation of the WireDB interface that should only be used as
// a mock in tests. It embeds the MockDB, as it is an extension of the existing database
// methods.
type MockWireDB struct {
	MockDB
	MockResolveOrderByAuthorization func(ctx context.Context, authorizationID,
		challengeID, accountID, provisionerID string) (string, error)
	MockGetAllOrdersByAccountID func(ctx context.Context, accountID string) ([]string, error)
	MockGetDpopToken            func(ctx context.Context, orderID string) (map[string]any, error)
	MockCreateDpopToken         func(ctx context.Context, orderID string, dpop map[string]any) error
	MockGetOidcToken            func(ctx context.Context, orderID string) (map[string]any, error)
	MockCreateOidcToken         func(ctx context.Context, orderID string, idToken map[string]any) error
}

// CreateAccount mock.
func (m *MockDB) CreateAccount(ctx context.Context, acc *Account) error {
	if m.MockCreateAccount != nil {
		return m.MockCreateAccount(ctx, acc)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// GetAccount mock.
func (m *MockDB) GetAccount(ctx context.Context, id string) (*Account, error) {
	if m.MockGetAccount != nil {
		return m.MockGetAccount(ctx, id)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*Account), m.MockError
}

// GetAccountByKeyID mock
func (m *MockDB) GetAccountByKeyID(ctx context.Context, kid string) (*Account, error) {
	if m.MockGetAccountByKeyID != nil {
		return m.MockGetAccountByKeyID(ctx, kid)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*Account), m.MockError
}

// UpdateAccount mock
func (m *MockDB) UpdateAccount(ctx context.Context, acc *Account) error {
	if m.MockUpdateAccount != nil {
		return m.MockUpdateAccount(ctx, acc)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// CreateExternalAccountKey mock
func (m *MockDB) CreateExternalAccountKey(ctx context.Context, provisionerID, reference string) (*ExternalAccountKey, error) {
	if m.MockCreateExternalAccountKey != nil {
		return m.MockCreateExternalAccountKey(ctx, provisionerID, reference)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*ExternalAccountKey), m.MockError
}

// GetExternalAccountKey mock
func (m *MockDB) GetExternalAccountKey(ctx context.Context, provisionerID, keyID string) (*ExternalAccountKey, error) {
	if m.MockGetExternalAccountKey != nil {
		return m.MockGetExternalAccountKey(ctx, provisionerID, keyID)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*ExternalAccountKey), m.MockError
}

// GetExternalAccountKeys mock
func (m *MockDB) GetExternalAccountKeys(ctx context.Context, provisionerID, cursor string, limit int) ([]*ExternalAccountKey, string, error) {
	if m.MockGetExternalAccountKeys != nil {
		return m.MockGetExternalAccountKeys(ctx, provisionerID, cursor, limit)
	} else if m.MockError != nil {
		return nil, "", m.MockError
	}
	return m.MockRet1.([]*ExternalAccountKey), "", m.MockError
}

// GetExternalAccountKeyByReference mock
func (m *MockDB) GetExternalAccountKeyByReference(ctx context.Context, provisionerID, reference string) (*ExternalAccountKey, error) {
	if m.MockGetExternalAccountKeyByReference != nil {
		return m.MockGetExternalAccountKeyByReference(ctx, provisionerID, reference)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*ExternalAccountKey), m.MockError
}

// GetExternalAccountKeyByAccountID mock
func (m *MockDB) GetExternalAccountKeyByAccountID(ctx context.Context, provisionerID, accountID string) (*ExternalAccountKey, error) {
	if m.MockGetExternalAccountKeyByAccountID != nil {
		return m.MockGetExternalAccountKeyByAccountID(ctx, provisionerID, accountID)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*ExternalAccountKey), m.MockError
}

// DeleteExternalAccountKey mock
func (m *MockDB) DeleteExternalAccountKey(ctx context.Context, provisionerID, keyID string) error {
	if m.MockDeleteExternalAccountKey != nil {
		return m.MockDeleteExternalAccountKey(ctx, provisionerID, keyID)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// UpdateExternalAccountKey mock
func (m *MockDB) UpdateExternalAccountKey(ctx context.Context, provisionerID string, eak *ExternalAccountKey) error {
	if m.MockUpdateExternalAccountKey != nil {
		return m.MockUpdateExternalAccountKey(ctx, provisionerID, eak)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// CreateNonce mock
func (m *MockDB) CreateNonce(ctx context.Context) (Nonce, error) {
	if m.MockCreateNonce != nil {
		return m.MockCreateNonce(ctx)
	} else if m.MockError != nil {
		return Nonce(""), m.MockError
	}
	return m.MockRet1.(Nonce), m.MockError
}

// DeleteNonce mock
func (m *MockDB) DeleteNonce(ctx context.Context, nonce Nonce) error {
	if m.MockDeleteNonce != nil {
		return m.MockDeleteNonce(ctx, nonce)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// CreateAuthorization mock
func (m *MockDB) CreateAuthorization(ctx context.Context, az *Authorization) error {
	if m.MockCreateAuthorization != nil {
		return m.MockCreateAuthorization(ctx, az)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// GetAuthorization mock
func (m *MockDB) GetAuthorization(ctx context.Context, id string) (*Authorization, error) {
	if m.MockGetAuthorization != nil {
		return m.MockGetAuthorization(ctx, id)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*Authorization), m.MockError
}

// UpdateAuthorization mock
func (m *MockDB) UpdateAuthorization(ctx context.Context, az *Authorization) error {
	if m.MockUpdateAuthorization != nil {
		return m.MockUpdateAuthorization(ctx, az)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// GetAuthorizationsByAccountID mock
func (m *MockDB) GetAuthorizationsByAccountID(ctx context.Context, accountID string) ([]*Authorization, error) {
	if m.MockGetAuthorizationsByAccountID != nil {
		return m.MockGetAuthorizationsByAccountID(ctx, accountID)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return nil, m.MockError
}

// CreateCertificate mock
func (m *MockDB) CreateCertificate(ctx context.Context, cert *Certificate) error {
	if m.MockCreateCertificate != nil {
		return m.MockCreateCertificate(ctx, cert)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// GetCertificate mock
func (m *MockDB) GetCertificate(ctx context.Context, id string) (*Certificate, error) {
	if m.MockGetCertificate != nil {
		return m.MockGetCertificate(ctx, id)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*Certificate), m.MockError
}

// GetCertificateBySerial mock
func (m *MockDB) GetCertificateBySerial(ctx context.Context, serial string) (*Certificate, error) {
	if m.MockGetCertificateBySerial != nil {
		return m.MockGetCertificateBySerial(ctx, serial)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*Certificate), m.MockError
}

// CreateChallenge mock
func (m *MockDB) CreateChallenge(ctx context.Context, ch *Challenge) error {
	if m.MockCreateChallenge != nil {
		return m.MockCreateChallenge(ctx, ch)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// GetChallenge mock
func (m *MockDB) GetChallenge(ctx context.Context, chID, azID string) (*Challenge, error) {
	if m.MockGetChallenge != nil {
		return m.MockGetChallenge(ctx, chID, azID)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*Challenge), m.MockError
}

// UpdateChallenge mock
func (m *MockDB) UpdateChallenge(ctx context.Context, ch *Challenge) error {
	if m.MockUpdateChallenge != nil {
		return m.MockUpdateChallenge(ctx, ch)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// CreateOrder mock
func (m *MockDB) CreateOrder(ctx context.Context, o *Order) error {
	if m.MockCreateOrder != nil {
		return m.MockCreateOrder(ctx, o)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// GetOrder mock
func (m *MockDB) GetOrder(ctx context.Context, id string) (*Order, error) {
	if m.MockGetOrder != nil {
		return m.MockGetOrder(ctx, id)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(*Order), m.MockError
}

// UpdateOrder mock
func (m *MockDB) UpdateOrder(ctx context.Context, o *Order) error {
	if m.MockUpdateOrder != nil {
		return m.MockUpdateOrder(ctx, o)
	} else if m.MockError != nil {
		return m.MockError
	}
	return m.MockError
}

// GetOrdersByAccountID mock
func (m *MockDB) GetOrdersByAccountID(ctx context.Context, accID string) ([]string, error) {
	if m.MockGetOrdersByAccountID != nil {
		return m.MockGetOrdersByAccountID(ctx, accID)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.([]string), m.MockError
}

// GetAllOrdersByAccountID returns a list of any order IDs owned by the account.
func (m *MockWireDB) GetAllOrdersByAccountID(ctx context.Context, accountID string) ([]string, error) {
	if m.MockGetAllOrdersByAccountID != nil {
		return m.MockGetAllOrdersByAccountID(ctx, accountID)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.([]string), m.MockError
}

// ResolveOrderByAuthorization lets Wire unit fixtures provide their exact
// challenge-to-order binding. Production stores verify it persistently.
func (m *MockWireDB) ResolveOrderByAuthorization(ctx context.Context,
	authorizationID, challengeID, accountID, provisionerID string,
) (string, error) {
	if m.MockResolveOrderByAuthorization != nil {
		return m.MockResolveOrderByAuthorization(ctx, authorizationID,
			challengeID, accountID, provisionerID)
	}
	return "", errors.New("Wire authorization order fixture is unavailable")
}

// GetDpop retrieves a DPoP from the database.
func (m *MockWireDB) GetDpopToken(ctx context.Context, orderID string) (map[string]any, error) {
	if m.MockGetDpopToken != nil {
		return m.MockGetDpopToken(ctx, orderID)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(map[string]any), m.MockError
}

// CreateDpop creates DPoP resources and saves them to the DB.
func (m *MockWireDB) CreateDpopToken(ctx context.Context, orderID string, dpop map[string]any) error {
	if m.MockCreateDpopToken != nil {
		return m.MockCreateDpopToken(ctx, orderID, dpop)
	}
	return m.MockError
}

// GetOidcToken retrieves an oidc token from the database.
func (m *MockWireDB) GetOidcToken(ctx context.Context, orderID string) (map[string]any, error) {
	if m.MockGetOidcToken != nil {
		return m.MockGetOidcToken(ctx, orderID)
	} else if m.MockError != nil {
		return nil, m.MockError
	}
	return m.MockRet1.(map[string]any), m.MockError
}

// CreateOidcToken creates oidc token resources and saves them to the DB.
func (m *MockWireDB) CreateOidcToken(ctx context.Context, orderID string, idToken map[string]any) error {
	if m.MockCreateOidcToken != nil {
		return m.MockCreateOidcToken(ctx, orderID, idToken)
	}
	return m.MockError
}
