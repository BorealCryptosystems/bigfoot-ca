package nosql

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/pkg/errors"
	"github.com/smallstep/nosql"
)

// Mutex for locking ordersByAccount index operations.
var ordersByAccountMux sync.Mutex

type dbOrder struct {
	ID               string                    `json:"id"`
	AccountID        string                    `json:"accountID"`
	ProvisionerID    string                    `json:"provisionerID"`
	Identifiers      []acme.Identifier         `json:"identifiers"`
	AuthorizationIDs []string                  `json:"authorizationIDs"`
	Status           acme.Status               `json:"status"`
	NotBefore        time.Time                 `json:"notBefore"`
	NotAfter         time.Time                 `json:"notAfter"`
	CreatedAt        time.Time                 `json:"createdAt"`
	ExpiresAt        time.Time                 `json:"expiresAt"`
	CertificateID    string                    `json:"certificate,omitempty"`
	Error            *acme.Error               `json:"error,omitempty"`
	MTC              *acme.MTCOrderBinding     `json:"mtc,omitempty"`
	MTCLifecycle     *acme.MTCLifecycleBinding `json:"mtcLifecycle,omitempty"`
	PoP              *acme.PoPOrderBinding     `json:"pop,omitempty"`
}

func (a *dbOrder) clone() *dbOrder {
	b := *a
	return &b
}

// getDBOrder retrieves and unmarshals an ACME Order type from the database.
func (db *DB) getDBOrder(_ context.Context, id string) (*dbOrder, error) {
	b, err := db.db.Get(orderTable, []byte(id))
	if nosql.IsErrNotFound(err) {
		return nil, acme.NewError(acme.ErrorMalformedType, "order %s not found", id)
	} else if err != nil {
		return nil, errors.Wrapf(err, "error loading order %s", id)
	}
	o := new(dbOrder)
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, errors.Wrapf(err, "error unmarshaling order %s into dbOrder", id)
	}
	if o.MTCLifecycle != nil &&
		(o.MTC == nil || !o.MTC.Valid() || !o.MTCLifecycle.Valid() ||
			o.MTCLifecycle.CSRHash != o.MTC.CSRHash) {
		return nil, acme.NewErrorISE("invalid MTC lifecycle order binding")
	}
	return o, nil
}

// GetOrder retrieves an ACME Order from the database.
func (db *DB) GetOrder(ctx context.Context, id string) (*acme.Order, error) {
	dbo, err := db.getDBOrder(ctx, id)
	if err != nil {
		return nil, err
	}
	if db.sqlShared && dbo.Status == acme.StatusProcessing && dbo.MTC == nil {
		if err := db.CheckClassicFinalization(ctx, dbo.ID,
			dbo.AccountID, [32]byte{}); err != nil {
			return nil, err
		}
	}

	o := &acme.Order{
		ID:               dbo.ID,
		AccountID:        dbo.AccountID,
		ProvisionerID:    dbo.ProvisionerID,
		CertificateID:    dbo.CertificateID,
		Status:           dbo.Status,
		ExpiresAt:        dbo.ExpiresAt,
		Identifiers:      dbo.Identifiers,
		NotBefore:        dbo.NotBefore,
		NotAfter:         dbo.NotAfter,
		AuthorizationIDs: dbo.AuthorizationIDs,
		Error:            dbo.Error,
		MTC:              dbo.MTC,
		MTCLifecycle:     dbo.MTCLifecycle,
		PoP:              dbo.PoP,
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
	db.orderMu.Lock()
	if o == nil || o.MTC != nil || o.MTCLifecycle != nil || o.PoP != nil ||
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

	now := clock.Now()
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
	}
	if db.sqlShared {
		db.orderMu.Unlock()
		return db.createSQLOrder(ctx, dbo)
	}
	if err := db.save(ctx, o.ID, dbo, nil, "order", orderTable); err != nil {
		db.orderMu.Unlock()
		return err
	}
	db.orderMu.Unlock()

	_, err = db.updateAddOrderIDs(ctx, o.AccountID, false, o.ID)
	if err != nil {
		return err
	}
	return nil
}

// UpdateOrder saves an updated ACME Order to the database.
func (db *DB) UpdateOrder(ctx context.Context, o *acme.Order) error {
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	if o == nil {
		return acme.NewErrorISE("invalid order")
	}
	old, err := db.getDBOrder(ctx, o.ID)
	if err != nil {
		return err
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

	return db.save(ctx, old.ID, nu, old, "order", orderTable)
}

// ReserveMTCOrder atomically binds an owned ready order to exactly one MTC
// request. The public state stays ready until the log entry is durable. A
// crash before submission leaves a retryable ready order with the same binding.
func (db *DB) ReserveMTCOrder(ctx context.Context, orderID, accountID,
	provisionerID string, binding acme.MTCOrderBinding,
) (*acme.Order, error) {
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	if ctx == nil || ctx.Err() != nil || orderID == "" || accountID == "" ||
		provisionerID == "" || !binding.Valid() {
		return nil, acme.NewError(acme.ErrorMalformedType, "invalid MTC order reservation")
	}
	old, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if old.AccountID != accountID || old.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"account or provisioner does not own order")
	}
	if old.Status != acme.StatusReady ||
		old.CertificateID != "" || !clock.Now().Before(old.ExpiresAt) {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"order is not ready for MTC issuance")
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
		return db.GetOrder(ctx, orderID)
	}
	nu := old.clone()
	nu.MTC = &binding
	if err := db.save(ctx, orderID, nu, old, "order", orderTable); err != nil {
		return nil, err
	}
	return db.GetOrder(ctx, orderID)
}

// MarkMTCOrderProcessing publishes the ACME processing state only after the
// authorized request has been appended to the MTC journal. Its caller owns
// proof of that append; the database enforces the same durable binding.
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
	if old.Status != acme.StatusReady || !clock.Now().Before(old.ExpiresAt) {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"order is not ready for MTC processing")
	}
	nu := old.clone()
	nu.Status = acme.StatusProcessing
	if err := db.save(ctx, orderID, nu, old, "order", orderTable); err != nil {
		return nil, err
	}
	return db.GetOrder(ctx, orderID)
}

func (db *DB) updateAddOrderIDs(ctx context.Context, accID string, includeReadyOrders bool, addOids ...string) ([]string, error) {
	ordersByAccountMux.Lock()
	defer ordersByAccountMux.Unlock()

	var oldOids []string
	b, err := db.db.Get(ordersByAccountIDTable, []byte(accID))
	if err != nil {
		if !nosql.IsErrNotFound(err) {
			return nil, errors.Wrapf(err, "error loading orderIDs for account %s", accID)
		}
	} else {
		if err := json.Unmarshal(b, &oldOids); err != nil {
			return nil, errors.Wrapf(err, "error unmarshaling orderIDs for account %s", accID)
		}
	}

	// Remove any order that is not in PENDING state and update the stored list
	// before returning.
	//
	// According to RFC 8555:
	// The server SHOULD include pending orders and SHOULD NOT include orders
	// that are invalid in the array of URLs.
	pendOids := []string{}
	for _, oid := range oldOids {
		o, err := db.GetOrder(ctx, oid)
		if err != nil {
			return nil, acme.WrapErrorISE(err, "error loading order %s for account %s", oid, accID)
		}
		// A closed PoP gate must not block the legacy account order index.
		// Exclude expired PoP orders here; their durable transition belongs to
		// the PoP worker or their own route.
		if o.PoP != nil && !clock.Now().Before(o.ExpiresAt) {
			continue
		}
		if o.PoP == nil {
			err = o.UpdateStatus(ctx, db)
		}
		if err != nil {
			return nil, acme.WrapErrorISE(err, "error updating order %s for account %s", oid, accID)
		}

		if o.Status == acme.StatusPending || (o.Status == acme.StatusReady && includeReadyOrders) {
			pendOids = append(pendOids, oid)
		}
	}
	pendOids = append(pendOids, addOids...)
	var (
		_old any = oldOids
		_new any = pendOids
	)
	switch {
	case len(oldOids) == 0 && len(pendOids) == 0:
		// If list has not changed from empty, then no need to write the DB.
		return []string{}, nil
	case len(oldOids) == 0:
		_old = nil
	case len(pendOids) == 0:
		_new = nil
	}
	if err = db.save(ctx, accID, _new, _old, "orderIDsByAccountID", ordersByAccountIDTable); err != nil {
		// Delete all orders that may have been previously stored if orderIDsByAccountID update fails.
		for _, oid := range addOids {
			// Ignore error from delete -- we tried our best.
			// TODO when we have logging w/ request ID tracking, logging this error.
			db.db.Del(orderTable, []byte(oid))
		}
		return nil, errors.Wrapf(err, "error saving orderIDs index for account %s", accID)
	}
	return pendOids, nil
}

// GetOrdersByAccountID returns a list of order IDs owned by the account.
func (db *DB) GetOrdersByAccountID(ctx context.Context, accID string) ([]string, error) {
	return db.updateAddOrderIDs(ctx, accID, false)
}

// GetAllOrdersByAccountID returns a list of any order IDs owned by the account.
func (db *DB) GetAllOrdersByAccountID(ctx context.Context, accID string) ([]string, error) {
	return db.updateAddOrderIDs(ctx, accID, true)
}
