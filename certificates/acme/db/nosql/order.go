package nosql

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/pkg/errors"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type dbOrder struct {
	ID                 string                    `json:"id"`
	AccountID          string                    `json:"accountID"`
	ProvisionerID      string                    `json:"provisionerID"`
	Identifiers        []acme.Identifier         `json:"identifiers"`
	AuthorizationIDs   []string                  `json:"authorizationIDs"`
	Status             acme.Status               `json:"status"`
	NotBefore          time.Time                 `json:"notBefore"`
	NotAfter           time.Time                 `json:"notAfter"`
	CreatedAt          time.Time                 `json:"createdAt"`
	ExpiresAt          time.Time                 `json:"expiresAt"`
	CertificateID      string                    `json:"certificate,omitempty"`
	Replaces           string                    `json:"replaces,omitempty"`
	ReplacementOverlap bool                      `json:"replacementOverlap,omitempty"`
	Profile            string                    `json:"profile,omitempty"`
	Error              *acme.Error               `json:"error,omitempty"`
	MTC                *acme.MTCOrderBinding     `json:"mtc,omitempty"`
	MTCLifecycle       *acme.MTCLifecycleBinding `json:"mtcLifecycle,omitempty"`
	PoP                *acme.PoPOrderBinding     `json:"pop,omitempty"`
	Assignment         *registry.Assignment      `json:"assignment,omitempty"`
	InitialPolicyJSON  []byte                    `json:"initialPolicy,omitempty"`
	coreRaw            []byte                    `json:"-"`
	stateRaw           []byte                    `json:"-"`
	indexRaw           []byte                    `json:"-"`
	terminalAt         *time.Time                `json:"-"`
	retainUntil        *time.Time                `json:"-"`
	policyRaw          []byte                    `json:"-"`
}

func (a *dbOrder) clone() *dbOrder {
	b := *a
	return &b
}

// getDBOrder retrieves and unmarshals an ACME Order type from the database.
func (db *DB) getDBOrder(ctx context.Context, id string) (*dbOrder, error) {
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return nil, err
	}
	return db.loadOrderV3(ctx, id)
}

// GetOrder retrieves an ACME Order from the database.
func (db *DB) GetOrder(ctx context.Context, id string) (*acme.Order, error) {
	dbo, err := db.getDBOrder(ctx, id)
	if err != nil {
		return nil, err
	}
	if dbo.Status == acme.StatusProcessing &&
		dbo.MTC == nil && dbo.PoP == nil {
		if db.slhFinalizationSupported {
			if err := db.CheckSLHFinalization(ctx, dbo.ID,
				dbo.AccountID, [32]byte{}); err == nil {
				return dbOrderToACME(dbo)
			} else if !errors.Is(err, acme.ErrNotFound) {
				return nil, err
			}
		}
		return db.RefreshClassicProcessingV3(ctx, dbo.ID, dbo.AccountID, dbo.ProvisionerID)
	}
	return dbOrderToACME(dbo)
}

func dbOrderToACME(dbo *dbOrder) (*acme.Order, error) {
	o := &acme.Order{
		ID:                 dbo.ID,
		Assignment:         dbo.Assignment,
		InitialPolicyJSON:  append([]byte(nil), dbo.InitialPolicyJSON...),
		AccountID:          dbo.AccountID,
		ProvisionerID:      dbo.ProvisionerID,
		CertificateID:      dbo.CertificateID,
		ReplacementOverlap: dbo.ReplacementOverlap,
		Replaces:           dbo.Replaces,
		Profile:            dbo.Profile,
		Status:             dbo.Status,
		ExpiresAt:          dbo.ExpiresAt,
		Identifiers:        dbo.Identifiers,
		NotBefore:          dbo.NotBefore,
		NotAfter:           dbo.NotAfter,
		AuthorizationIDs:   dbo.AuthorizationIDs,
		Error:              dbo.Error,
		MTC:                dbo.MTC,
		MTCLifecycle:       dbo.MTCLifecycle,
		PoP:                dbo.PoP,
	}
	if dbo.PoP != nil {
		if !dbo.PoP.Valid() {
			return nil, acme.NewErrorISE("invalid ACME PoP order binding")
		}
		o.PopKey = base64.RawURLEncoding.EncodeToString(dbo.PoP.SubjectSPKI)
	}

	return o, nil
}

// CreateOrder creates ACME Order resources and saves them to the DB.
func (db *DB) CreateOrder(ctx context.Context, o *acme.Order) error {
	if ctx == nil {
		return errors.New("ACME order creation context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if db == nil || db.db == nil {
		return errors.New("ACME order store is unavailable")
	}
	db.orderMu.Lock()
	if o == nil || o.Assignment != nil || o.MTC != nil || o.MTCLifecycle != nil || o.PoP != nil ||
		o.Replaces != "" ||
		!acme.ValidOrderProfile(o.Profile) ||
		len(o.Identifiers) == 0 ||
		len(o.Identifiers) > acme.MaxOrderIdentifiers ||
		len(o.AuthorizationIDs) > acme.MaxOrderIdentifiers ||
		o.Status == acme.StatusProcessing {
		db.orderMu.Unlock()
		return acme.NewErrorISE("invalid new order state")
	}
	var err error
	o.ID, err = randID()
	if err != nil {
		db.orderMu.Unlock()
		return err
	}

	var now time.Time
	if db.sqlShared {
		now, err = db.orderNow(ctx)
		if err != nil {
			db.orderMu.Unlock()
			return err
		}
	} else {
		now = clock.Now()
	}
	dbo := &dbOrder{
		ID:               o.ID,
		AccountID:        o.AccountID,
		ProvisionerID:    o.ProvisionerID,
		Status:           o.Status,
		CreatedAt:        now,
		ExpiresAt:        o.ExpiresAt,
		Identifiers:      o.Identifiers,
		NotBefore:        o.NotBefore,
		NotAfter:         o.NotAfter,
		AuthorizationIDs: o.AuthorizationIDs,
		Profile:          o.Profile,
	}
	if db.sqlShared {
		db.orderMu.Unlock()
		return db.createSQLOrder(ctx, dbo)
	}
	defer db.orderMu.Unlock()
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return err
	}
	accountKey := []byte(dbo.AccountID)
	accountRaw, err := db.getBoundedContext(ctx, accountTable, accountKey,
		maxClassicSQLAccountRecordBytes)
	if err != nil {
		return errors.Wrap(err, "read ACME account for order")
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != dbo.AccountID ||
		account.ProvisionerID != dbo.ProvisionerID ||
		account.Status != acme.StatusValid {
		return acme.ErrAccountKeyInactive
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, accountKey, accountRaw)
	if err := db.createOrderV3Tx(ctx, tx, dbo); err != nil {
		return err
	}
	return db.updateContext(ctx, tx)
}

// UpdateOrder saves an updated ACME Order to the database.
func (db *DB) UpdateOrder(ctx context.Context, o *acme.Order) error {
	return db.updateOrder(ctx, o, orderUpdateGeneral)
}

type orderUpdateKind uint8

const (
	orderUpdateGeneral orderUpdateKind = iota
	orderUpdateExpired
	orderUpdateReady
)

// UpdateExpiredOrder accepts only the expiry transition selected by
// Order.UpdateStatus. SQL rechecks the deadline after locking the old state.
func (db *DB) UpdateExpiredOrder(ctx context.Context, o *acme.Order) error {
	if o == nil || o.Status != acme.StatusInvalid {
		return acme.NewErrorISE("invalid expired order transition")
	}
	return db.updateOrder(ctx, o, orderUpdateExpired)
}

// UpdateReadyOrder validates account, authorization and expiry again in the
// SQL transaction that publishes a newly ready order.
func (db *DB) UpdateReadyOrder(ctx context.Context, o *acme.Order) error {
	if o == nil || o.Status != acme.StatusReady {
		return acme.NewErrorISE("invalid ready order transition")
	}
	return db.updateOrder(ctx, o, orderUpdateReady)
}

func (db *DB) updateOrder(ctx context.Context, o *acme.Order,
	kind orderUpdateKind,
) error {
	if kind > orderUpdateReady {
		return acme.NewErrorISE("invalid order update operation")
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	if o == nil {
		return acme.NewErrorISE("invalid order")
	}
	old, err := db.getDBOrder(ctx, o.ID)
	if err != nil {
		return err
	}
	if len(old.stateRaw) == 0 {
		return acme.NewErrorISE("ACME order requires v3 state")
	}
	if db.sqlShared && (old.MTC != nil || o.MTC != nil) {
		if err := db.requireMTCSQLAuthorityFence(); err != nil {
			return err
		}
	}
	if o.Replaces != old.Replaces || o.ReplacementOverlap != old.ReplacementOverlap {
		return acme.NewErrorISE("ACME replacement binding cannot change")
	}
	if kind == orderUpdateExpired && old.Status != acme.StatusPending &&
		old.Status != acme.StatusReady {
		return acme.NewErrorISE("order is no longer pending or ready")
	}
	if kind == orderUpdateReady && old.Status != acme.StatusPending {
		return acme.NewErrorISE("order is no longer pending")
	}
	if old.MTC == nil &&
		(old.Status == acme.StatusProcessing ||
			old.Status == acme.StatusValid ||
			old.Status == acme.StatusInvalid ||
			o.Status == acme.StatusProcessing ||
			o.Status == acme.StatusValid) {
		return acme.NewErrorISE("classic v3 order requires its atomic transition")
	}
	if old.MTC != nil &&
		(old.Status == acme.StatusProcessing ||
			old.Status == acme.StatusValid ||
			old.Status == acme.StatusInvalid) {
		return acme.NewErrorISE("MTC v3 order requires its atomic terminal transition")
	}
	if db.slhFinalizationSupported && old.Status == acme.StatusProcessing &&
		old.MTC == nil {
		getter, ok := db.db.(boundedPointGetter)
		if !ok {
			return errors.New("bounded SLH intent reads are unavailable")
		}
		if _, err := getter.GetBounded(slhFinalizationTable,
			[]byte(old.ID), maxSLHIntentRecordBytes); err == nil {
			return acme.NewErrorISE("SLH processing order requires its terminal transaction")
		} else if !nosql.IsErrNotFound(err) {
			return err
		}
	}
	if db.sqlShared && old.MTC == nil &&
		(old.Status == acme.StatusProcessing ||
			o.Status == acme.StatusProcessing) {
		return acme.NewErrorISE("classic SQL processing order requires its reserved finalization")
	}
	if db.sqlShared && old.MTC == nil &&
		(old.Status == acme.StatusValid || old.Status == acme.StatusInvalid) &&
		(o.Status != old.Status || o.CertificateID != old.CertificateID) {
		return acme.NewErrorISE("terminal classic SQL order cannot change")
	}
	if old.PoP != nil || o.PoP != nil {
		return acme.NewErrorISE("PoP order requires an atomic transition")
	}
	if (old.Assignment == nil) != (o.Assignment == nil) ||
		old.Assignment != nil && *o.Assignment != *old.Assignment ||
		!bytes.Equal(old.InitialPolicyJSON, o.InitialPolicyJSON) {
		return acme.NewErrorISE("ACME order assignment changed")
	}
	if o.Profile != old.Profile {
		return acme.NewErrorISE("ACME order profile changed")
	}

	nu := old.clone()
	if o.Status == acme.StatusProcessing && (old.MTC == nil || !old.MTC.Valid()) {
		return acme.NewErrorISE("processing order requires an MTC reservation")
	}
	if old.MTC != nil {
		if old.MTCLifecycle != nil &&
			(o.MTCLifecycle == nil || *old.MTCLifecycle != *o.MTCLifecycle) ||
			old.MTCLifecycle == nil && o.MTCLifecycle != nil {
			return acme.NewErrorISE("MTC lifecycle order binding changed")
		}
		if !old.MTC.Valid() || o.MTC == nil || *old.MTC != *o.MTC {
			return acme.NewErrorISE("MTC order binding changed")
		}
		if old.Status != acme.StatusReady && old.Status != acme.StatusProcessing &&
			old.Status != acme.StatusValid && old.Status != acme.StatusInvalid {
			return acme.NewErrorISE("invalid MTC order transition")
		}
		if (old.Status == acme.StatusValid || old.Status == acme.StatusInvalid) &&
			(o.Status != old.Status || o.CertificateID != old.CertificateID) {
			return acme.NewErrorISE("terminal MTC order cannot change")
		}
		if old.Status == acme.StatusReady && o.Status != acme.StatusReady &&
			o.Status != acme.StatusInvalid {
			return acme.NewErrorISE("reserved MTC order cannot bypass submission")
		}
		if old.Status == acme.StatusProcessing && o.Status != acme.StatusProcessing &&
			o.Status != acme.StatusValid && o.Status != acme.StatusInvalid {
			return acme.NewErrorISE("invalid MTC order transition")
		}
		if o.Status == acme.StatusProcessing && o.CertificateID != "" {
			return acme.NewErrorISE("processing MTC order has a certificate")
		}
		if o.Status == acme.StatusValid && o.CertificateID == "" {
			return acme.NewErrorISE("MTC order has no certificate")
		}
		if old.Status == acme.StatusProcessing && o.Status == acme.StatusValid {
			cert, err := db.GetCertificate(ctx, o.CertificateID)
			if err != nil || cert == nil || cert.Leaf == nil ||
				cert.AccountID != old.AccountID || cert.OrderID != old.ID {
				return acme.NewErrorISE("MTC certificate is not registered for this order")
			}
		}
	}
	if old.MTC == nil && o.MTCLifecycle != nil {
		return acme.NewErrorISE("MTC lifecycle order has no reservation")
	}

	nu.Status = o.Status
	nu.Error = o.Error
	nu.CertificateID = o.CertificateID
	if err := db.setOrderV3Retention(ctx, nu); err != nil {
		return err
	}
	tx := new(database.Tx)
	if err := db.transitionOrderV3Tx(tx, old, nu); err != nil {
		return err
	}
	if db.sqlShared && old.Status == acme.StatusPending &&
		nu.Status == acme.StatusReady {
		now, err := db.orderNow(ctx)
		if err != nil {
			return err
		}
		authorizationDeadline, err := db.compareOrderAuthorizationAtTx(
			tx, old, now)
		if err != nil {
			return err
		}
		deadline := old.ExpiresAt
		if authorizationDeadline.Before(deadline) {
			deadline = authorizationDeadline
		}
		tx.AssertBeforeServerTime(deadline)
	}
	if kind == orderUpdateExpired && db.sqlShared {
		tx.AssertAtOrAfterServerTime(old.ExpiresAt)
	}
	if db.sqlShared && (kind == orderUpdateExpired || old.Status == acme.StatusPending &&
		nu.Status == acme.StatusReady) {
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return err
		}
	}
	return db.db.Update(tx)
}

// ReserveMTCOrder atomically binds an owned ready order to one MTC request
// and marks it processing before the caller can append to the journal.
// A reserved request requires reconciliation rather than blind resubmission.
func (db *DB) ReserveMTCOrder(ctx context.Context, orderID, accountID,
	provisionerID string, binding acme.MTCOrderBinding,
) (*acme.Order, error) {
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	if ctx == nil || ctx.Err() != nil || orderID == "" || accountID == "" ||
		provisionerID == "" || !binding.Valid() {
		return nil, acme.NewError(acme.ErrorMalformedType, "invalid MTC order reservation")
	}
	if db.sqlShared {
		if err := db.requireMTCSQLAuthorityFence(); err != nil {
			return nil, err
		}
	}
	old, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if old.AccountID != accountID || old.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"account or provisioner does not own order")
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, err
	}
	if old.Status != acme.StatusReady ||
		old.CertificateID != "" || !now.Before(old.ExpiresAt) {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"order is not ready for MTC issuance")
	}
	if len(old.stateRaw) == 0 {
		return nil, acme.NewErrorISE("MTC reservation requires v3 order state")
	}
	if old.MTC != nil {
		if old.MTCLifecycle != nil {
			return nil, acme.NewError(acme.ErrorOrderNotReadyType,
				"MTC lifecycle order requires its proof")
		}
		if !old.MTC.Valid() || *old.MTC != binding {
			return nil, acme.NewError(acme.ErrorOrderNotReadyType,
				"order is reserved for a different MTC request")
		}
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"reserved MTC order requires reconciliation")
	}
	nu := old.clone()
	nu.MTC = &binding
	nu.Status = acme.StatusProcessing
	tx := new(database.Tx)
	if err := db.compareMTCFamilyReservation(ctx, tx, binding); err != nil {
		return nil, err
	}
	authorizationDeadline, err := db.compareOrderAuthorizationAtTx(tx,
		old, now)
	if err != nil {
		return nil, err
	}
	if err := db.transitionOrderV3Tx(tx, old, nu); err != nil {
		return nil, err
	}
	if db.sqlShared {
		deadline := old.ExpiresAt
		if authorizationDeadline.Before(deadline) {
			deadline = authorizationDeadline
		}
		tx.AssertBeforeServerTime(deadline)
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return nil, err
		}
	}
	if err := db.db.Update(tx); err != nil {
		if db.sqlShared && errors.Is(err, database.ErrTimeConditionFailed) {
			return nil, acme.NewError(acme.ErrorOrderNotReadyType,
				"MTC order expired before reservation")
		}
		return nil, err
	}
	return db.GetOrder(ctx, orderID)
}

// MarkMTCOrderProcessing checks the binding after submission. A current
// reservation is already processing; an unreserved ready order cannot
// advance without its guarded issuance reservation.
func (db *DB) MarkMTCOrderProcessing(ctx context.Context, orderID, accountID,
	provisionerID string, binding acme.MTCOrderBinding,
) (*acme.Order, error) {
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	if ctx == nil || ctx.Err() != nil || orderID == "" || accountID == "" ||
		provisionerID == "" || !binding.Valid() {
		return nil, acme.NewError(acme.ErrorMalformedType, "invalid MTC order transition")
	}
	old, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if old.AccountID != accountID || old.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"account or provisioner does not own order")
	}
	if old.MTC == nil || !old.MTC.Valid() || *old.MTC != binding ||
		old.CertificateID != "" {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"order has a different MTC request")
	}
	if old.Status == acme.StatusProcessing {
		return db.GetOrder(ctx, orderID)
	}
	return nil, acme.NewError(acme.ErrorOrderNotReadyType,
		"MTC order requires a prior issuance reservation")
}

// GetOrdersByAccountID returns a list of order IDs owned by the account.
func (db *DB) GetOrdersByAccountID(ctx context.Context, accID string) ([]string, error) {
	return db.projectAccountOrders(ctx, accID, false)
}

// GetAllOrdersByAccountID returns a list of any order IDs owned by the account.
func (db *DB) GetAllOrdersByAccountID(ctx context.Context, accID string) ([]string, error) {
	return db.projectAccountOrders(ctx, accID, true)
}
