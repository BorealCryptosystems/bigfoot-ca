// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

var orderV3CompleteKey = []byte("complete")
var orderV3CompleteValue = []byte("v3")

const maxOrderV3SnapshotAttempts = 3

var errOrderV3SnapshotChanged = errors.New("ACME order changed during read")

// CheckOrderV3Marker performs a read-only preflight before an offline tool
// constructs the ACME store, whose constructor may create missing tables.
// Authority-role verification remains the caller's separate responsibility.
func CheckOrderV3Marker(store *authoritydb.DB) error {
	if store == nil || store.DB == nil {
		return errors.New("ACME order store is unavailable")
	}
	if !orderV3WritersIntegrated {
		return ErrOrderV3Unavailable
	}
	value, err := store.GetBounded(orderV3MetaTable,
		orderV3CompleteKey, len(orderV3CompleteValue))
	if err != nil || !bytes.Equal(value, orderV3CompleteValue) {
		return errors.New("ACME order v3 schema is not active")
	}
	return nil
}

func (db *DB) orderV3Active() (bool, error) {
	if db == nil || db.db == nil {
		return false, errors.New("ACME order store is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return false, errors.New("bounded ACME order reads are unavailable")
	}
	value, err := getter.GetBounded(orderV3MetaTable,
		orderV3CompleteKey, len(orderV3CompleteValue))
	return validateOrderV3Marker(value, err)
}

func (db *DB) orderV3ActiveContext(ctx context.Context) (bool, error) {
	value, err := db.getBoundedContext(ctx, orderV3MetaTable,
		orderV3CompleteKey, len(orderV3CompleteValue))
	return validateOrderV3Marker(value, err)
}

func validateOrderV3Marker(value []byte, err error) (bool, error) {
	if nosql.IsErrNotFound(err) {
		return false, fmt.Errorf("ACME order v3 schema marker is absent: %w", err)
	}
	if err != nil {
		return false, fmt.Errorf("read ACME order schema marker: %w", err)
	}
	if !bytes.Equal(value, orderV3CompleteValue) {
		return false, errors.New("invalid ACME order schema marker")
	}
	if !orderV3WritersIntegrated {
		return false, ErrOrderV3Unavailable
	}
	return true, nil
}

// ClassicOrderV3Active reports whether the split order schema is active.
func (db *DB) ClassicOrderV3Active() (bool, error) {
	return db.orderV3Active()
}

// loadOrderV3 reconstructs one order from independently bounded records.
// Readers must not turn this record or the page index into authorization:
// issuance still checks the account, provisioner, intent and challenge.
func (db *DB) loadOrderV3(ctx context.Context, id string) (*dbOrder, error) {
	return db.loadOrderV3WithIndex(ctx, id, true)
}

// loadOrderV3WithIndex may skip the compact index only for an offline audit
// that reconstructs its value from the independently verified durable rows.
func (db *DB) loadOrderV3WithIndex(ctx context.Context, id string,
	requireIndex bool,
) (*dbOrder, error) {
	var lastErr error
	for attempt := 0; attempt < maxOrderV3SnapshotAttempts; attempt++ {
		order, err := db.readOrderV3Snapshot(ctx, id, requireIndex)
		if !errors.Is(err, errOrderV3SnapshotChanged) {
			return order, err
		}
		lastErr = err
		if ctx != nil && ctx.Err() != nil {
			return nil, errors.Join(lastErr, ctx.Err())
		}
	}
	return nil, lastErr
}

func (db *DB) readOrderV3Snapshot(ctx context.Context, id string,
	requireIndex bool,
) (*dbOrder, error) {
	if db == nil || db.db == nil || ctx == nil ||
		!validAccountOrderID(id) {
		return nil, errors.New("invalid ACME order read")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	getter, ok := db.db.(database.ContextBoundedReader)
	if !ok {
		return nil, fmt.Errorf("bounded ACME order reads are unavailable: %w", database.ErrOpNotSupported)
	}
	coreRaw, err := getter.GetBoundedContext(ctx, orderCoreV3Table,
		[]byte(id), maxOrderV3CoreBytes)
	if err != nil {
		return nil, fmt.Errorf("read ACME order core: %w", err)
	}
	var core orderCoreV3
	if err := canonicalOrderJSON(coreRaw, &core, maxOrderV3CoreBytes); err != nil ||
		core.Version != 3 || core.ID != id ||
		len(core.Identifiers) == 0 ||
		len(core.Identifiers) > acme.MaxOrderIdentifiers ||
		len(core.AuthorizationIDs) > acme.MaxOrderIdentifiers ||
		!validAccountOrderID(core.AccountID) ||
		!validAccountOrderProvisionerID(core.ProvisionerID) ||
		core.CreatedAt.IsZero() || core.ExpiresAt.IsZero() ||
		!core.CreatedAt.Before(core.ExpiresAt) ||
		!acme.ValidOrderProfile(core.Profile) ||
		core.PoP != nil && (!core.PoP.Valid() || core.Profile != "") {
		return nil, errors.New("invalid ACME order core")
	}
	stateRaw, err := getter.GetBoundedContext(ctx, orderStateV3Table,
		[]byte(id), maxOrderV3StateBytes)
	if err != nil {
		return nil, fmt.Errorf("read ACME order state: %w", err)
	}
	var state orderStateV3
	if err := canonicalOrderJSON(stateRaw, &state, maxOrderV3StateBytes); err != nil ||
		state.CoreHash != sha256.Sum256(coreRaw) ||
		!validOrderV3State(core, state) {
		return nil, errors.New("invalid ACME order state")
	}
	indexKey, err := accountOrderIndexKey(&dbOrder{
		ID: id, AccountID: core.AccountID, CreatedAt: core.CreatedAt,
	})
	if err != nil {
		return nil, err
	}
	var indexRaw []byte
	if requireIndex {
		indexRaw, err = getter.GetBoundedContext(ctx, accountOrderPageV3Table,
			indexKey, maxOrderV3IndexBytes)
		if err != nil {
			return nil, fmt.Errorf("read ACME order index: %w", err)
		}
		index, err := decodeOrderIndexV3(indexRaw)
		if err != nil || index.AccountID != core.AccountID ||
			index.OrderID != id || index.Status != state.Status ||
			!index.ExpiresAt.Equal(core.ExpiresAt) ||
			index.Revision != state.Revision || index.CoreHash != state.CoreHash {
			return nil, fmt.Errorf("%w: index differs from state",
				errOrderV3SnapshotChanged)
		}
	}
	order := &dbOrder{
		ID: id, AccountID: core.AccountID,
		ProvisionerID: core.ProvisionerID,
		Identifiers:   core.Identifiers, AuthorizationIDs: core.AuthorizationIDs,
		CreatedAt: core.CreatedAt, ExpiresAt: core.ExpiresAt,
		NotBefore: core.NotBefore, NotAfter: core.NotAfter,
		ReplacementOverlap: core.ReplacementOverlap,
		Replaces:           core.Replaces, Profile: core.Profile, PoP: core.PoP,
		Assignment:        core.Assignment,
		InitialPolicyJSON: core.InitialPolicyJSON,
		Status:            state.Status, CertificateID: state.CertificateID,
		MTC: state.MTC, coreRaw: coreRaw, stateRaw: stateRaw,
		indexRaw: indexRaw, terminalAt: state.TerminalAt,
		retainUntil: state.RetainUntil,
	}
	proofRaw, err := getter.GetBoundedContext(ctx, orderV3ProofReservationTable,
		[]byte(id), maxOrderV3QuotaRecordBytes)
	if err != nil {
		return nil, fmt.Errorf("read ACME order proof reservation: %w", err)
	}
	if _, err := readOrderV3ProofReservation(proofRaw, order); err != nil {
		return nil, err
	}
	if state.LifecycleHash != nil {
		data, err := readOrderV3Detail(ctx, getter, orderLifecycleV3Table,
			id, *state.LifecycleHash)
		if err != nil {
			return nil, err
		}
		var detail orderLifecycleV3
		if err := canonicalOrderJSON(data, &detail, maxOrderV3DetailBytes); err != nil ||
			detail.Version != 3 || detail.OrderID != id ||
			detail.AccountID != core.AccountID ||
			detail.ProvisionerID != core.ProvisionerID ||
			!detail.Binding.Valid() || state.MTC == nil ||
			detail.Binding.CSRHash != state.MTC.CSRHash {
			return nil, errors.New("invalid ACME order lifecycle detail")
		}
		order.MTCLifecycle = detail.Binding
	}
	if state.ProblemHash != nil {
		data, err := readOrderV3Detail(ctx, getter, orderProblemV3Table,
			id, *state.ProblemHash)
		if err != nil {
			return nil, err
		}
		var detail orderProblemV3
		if err := canonicalOrderJSON(data, &detail, maxOrderV3DetailBytes); err != nil ||
			detail.Version != 3 || detail.OrderID != id ||
			detail.AccountID != core.AccountID ||
			detail.ProvisionerID != core.ProvisionerID ||
			detail.Problem == nil || detail.Problem.Type == "" {
			return nil, errors.New("invalid ACME order problem detail")
		}
		order.Error = detail.Problem
	}
	// A mutation during a multi-record read is an uncertain snapshot. The
	// caller may retry the whole read, never combine two revisions.
	confirmed, err := getter.GetBoundedContext(ctx, orderStateV3Table,
		[]byte(id), maxOrderV3StateBytes)
	if err != nil {
		return nil, fmt.Errorf("confirm ACME order state: %w", err)
	}
	if !bytes.Equal(stateRaw, confirmed) {
		return nil, errOrderV3SnapshotChanged
	}
	return order, nil
}

func readOrderV3Detail(ctx context.Context, getter database.ContextBoundedReader, table []byte,
	orderID string, digest [sha256.Size]byte,
) ([]byte, error) {
	key, err := orderV3DetailKey(orderID, digest)
	if err != nil {
		return nil, err
	}
	data, err := getter.GetBoundedContext(ctx, table, key, maxOrderV3DetailBytes)
	if err != nil {
		return nil, fmt.Errorf("read ACME order detail: %w", err)
	}
	if sha256.Sum256(data) != digest {
		return nil, errors.New("ACME order detail is missing or invalid")
	}
	return data, nil
}

func (db *DB) putOrderV3DetailTx(tx *database.Tx, table []byte,
	orderID string, digest *[sha256.Size]byte, data []byte,
) (int, error) {
	return db.putOrderV3DetailTxContext(context.Background(), tx, table, orderID, digest, data)
}

func (db *DB) putOrderV3DetailTxContext(ctx context.Context, tx *database.Tx, table []byte,
	orderID string, digest *[sha256.Size]byte, data []byte,
) (int, error) {
	if digest == nil {
		if len(data) != 0 {
			return 0, errors.New("unreferenced ACME order detail")
		}
		return 0, nil
	}
	if len(data) == 0 || len(data) > maxOrderV3DetailBytes ||
		sha256.Sum256(data) != *digest {
		return 0, errors.New("invalid ACME order detail")
	}
	key, err := orderV3DetailKey(orderID, *digest)
	if err != nil {
		return 0, err
	}
	getter := contextBoundedPointView{
		ctx:   ctx,
		store: db,
	}
	prior, err := getter.GetBounded(table, key, maxOrderV3DetailBytes)
	if nosql.IsErrNotFound(err) {
		tx.Cmp(table, key, nil)
		tx.Set(table, key, data)
		return len(key) + len(data), nil
	}
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(prior, data) {
		return 0, errors.New("ACME order detail hash collision or read failure")
	}
	tx.Cmp(table, key, prior)
	return 0, nil
}

// createOrderV3Tx adds all order records to the caller's transaction. The
// caller includes account checks and any profile-specific records before
// Update; no signature or append may precede that commit.
func (db *DB) createOrderV3Tx(ctx context.Context, tx *database.Tx, order *dbOrder) error {
	if tx == nil || order == nil || order.MTC != nil ||
		order.MTCLifecycle != nil || order.Error != nil ||
		(order.Status != acme.StatusPending &&
			order.Status != acme.StatusReady) {
		return errors.New("invalid new ACME order state")
	}
	records, err := encodeOrderV3(order, 1, nil, nil)
	if err != nil {
		return err
	}
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	indexRaw, err := encodeOrderIndexV3(orderIndexV3FromRecords(
		orderV3Core(order), records.stateData))
	if err != nil {
		return err
	}
	key := []byte(order.ID)
	orderTx := new(database.Tx)
	orderTx.Cmp(orderCoreV3Table, key, nil)
	orderTx.Cmp(orderStateV3Table, key, nil)
	orderTx.Cmp(accountOrderPageV3Table, indexKey, nil)
	orderTx.Set(orderCoreV3Table, key, records.core)
	orderTx.Set(orderStateV3Table, key, records.state)
	orderTx.Set(accountOrderPageV3Table, indexKey, indexRaw)
	storedBytes := len(records.core) + len(records.state) +
		len(indexRaw) + 2*len(key) + len(indexKey)
	seen := make(map[string]struct{}, len(order.AuthorizationIDs))
	for _, authorizationID := range order.AuthorizationIDs {
		if !validAccountOrderID(authorizationID) {
			return errors.New("invalid ACME authorization in order")
		}
		if _, exists := seen[authorizationID]; exists {
			return errors.New("duplicate ACME authorization in order")
		}
		seen[authorizationID] = struct{}{}
		ref, err := json.Marshal(authorizationOrderRef{
			Version:       3,
			OrderID:       order.ID,
			AccountID:     order.AccountID,
			ProvisionerID: order.ProvisionerID,
		})
		if err != nil || len(ref) > maxAuthorizationOrderValueBytes {
			return errors.New("ACME authorization reference exceeds its bound")
		}
		authorizationKey := []byte(authorizationID)
		orderTx.Cmp(authorizationOrderV3Table, authorizationKey, nil)
		orderTx.Set(authorizationOrderV3Table, authorizationKey, ref)
		storedBytes += len(authorizationKey) + len(ref)
	}
	proofCharge, err := db.reserveOrderV3ProofTx(orderTx, order)
	if err != nil {
		return err
	}
	storedBytes += int(proofCharge)
	quotaTx := new(database.Tx)
	if err := db.updateOrderV3QuotaTxContext(ctx, quotaTx, order, 1,
		int64(storedBytes), true, true); err != nil {
		return err
	}
	prependOrderV3MarkerCmp(tx)
	tx.Operations = append(tx.Operations, orderTx.Operations...)
	tx.Operations = append(tx.Operations, quotaTx.Operations...)
	return orderTimeGuardsAfterComparisons(tx)
}

// prependOrderV3MarkerCmp keeps the schema check ahead of every mutation,
// including operations already assembled by the caller.
func prependOrderV3MarkerCmp(tx *database.Tx) {
	marker := new(database.Tx)
	marker.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Operations = append(marker.Operations, tx.Operations...)
}

// orderTimeGuardsAfterComparisons places each SQL clock condition after all
// record comparisons and before data writes. The caller owns the transaction
// and must not append more comparisons that protect the timed decision later.
func orderTimeGuardsAfterComparisons(tx *database.Tx) error {
	if tx == nil {
		return errors.New("ACME order transaction is unavailable")
	}
	operations := tx.Operations
	for _, operation := range operations {
		if operation == nil {
			return errors.New("ACME order transaction has a nil operation")
		}
		switch operation.Cmd {
		case database.CmpOrRollback, database.Set, database.Delete,
			database.BeforeServerTime, database.AtOrAfterServerTime:
		default:
			return errors.New("unsupported ACME order transaction operation")
		}
	}
	tx.Operations = nil
	for _, operation := range operations {
		if operation.Cmd == database.CmpOrRollback {
			tx.Operations = append(tx.Operations, operation)
		}
	}
	for _, operation := range operations {
		if operation.Cmd == database.BeforeServerTime ||
			operation.Cmd == database.AtOrAfterServerTime {
			tx.Operations = append(tx.Operations, operation)
		}
	}
	for _, operation := range operations {
		if operation.Cmd == database.Set || operation.Cmd == database.Delete {
			tx.Operations = append(tx.Operations, operation)
		}
	}
	return nil
}

// transitionOrderV3Tx changes only mutable state and content-addressed
// details. It compares the exact old bytes and account index in one Update.
func (db *DB) transitionOrderV3Tx(tx *database.Tx,
	old, next *dbOrder,
) error {
	return db.transitionOrderV3TxWithRecoveryMode(tx, old, next,
		noHistoricalOrderRecovery)
}

type historicalOrderRecovery uint8

const (
	noHistoricalOrderRecovery historicalOrderRecovery = iota
	mtcHistoricalOrderRecovery
	externalHistoricalOrderRecovery
)

// transitionOrderV3TxWithRecovery admits the exceptional historical MTC
// correction after the caller compares the completed certificate effect.
func (db *DB) transitionOrderV3TxWithRecovery(tx *database.Tx,
	old, next *dbOrder, historicalMTC bool,
) error {
	if historicalMTC {
		return db.transitionOrderV3TxWithRecoveryMode(tx, old, next,
			mtcHistoricalOrderRecovery)
	}
	return db.transitionOrderV3Tx(tx, old, next)
}

// transitionOrderV3HistoricalExternalTx is used only after the exact provider
// result, authorized signing claim, profile and CA receipt have been compared
// in the same transaction. It does not authorize another provider call.
func (db *DB) transitionOrderV3HistoricalExternalTx(tx *database.Tx,
	old, next *dbOrder,
) error {
	return db.transitionOrderV3TxWithRecoveryMode(tx, old, next,
		externalHistoricalOrderRecovery)
}

func (db *DB) transitionOrderV3TxWithRecoveryMode(tx *database.Tx,
	old, next *dbOrder, recovery historicalOrderRecovery,
) error {
	return db.transitionOrderV3TxWithRecoveryModeContext(context.Background(), tx, old, next, recovery)
}

func (db *DB) transitionOrderV3TxWithRecoveryModeContext(ctx context.Context, tx *database.Tx,
	old, next *dbOrder, recovery historicalOrderRecovery,
) error {
	if db == nil || tx == nil || old == nil || next == nil ||
		len(old.coreRaw) == 0 || len(old.stateRaw) == 0 ||
		len(old.indexRaw) == 0 {
		return errors.New("missing ACME order transition snapshot")
	}
	newCore, err := marshalOrderJSON(orderV3Core(next), maxOrderV3CoreBytes)
	if err != nil || !bytes.Equal(newCore, old.coreRaw) {
		return errors.New("immutable ACME order core changed")
	}
	var oldState orderStateV3
	if err := canonicalOrderJSON(old.stateRaw, &oldState,
		maxOrderV3StateBytes); err != nil ||
		oldState.Revision == ^uint64(0) {
		return errors.New("invalid ACME order revision")
	}
	if !validOrderV3Transition(oldState.Status, next.Status) &&
		!(recovery == mtcHistoricalOrderRecovery && db.sqlShared && old.MTC != nil &&
			old.MTC.Valid() && oldState.Status == acme.StatusInvalid &&
			old.Status == acme.StatusInvalid &&
			next.Status == acme.StatusValid &&
			old.CertificateID == "" && next.CertificateID == "mtc-"+old.ID) {
		if recovery != externalHistoricalOrderRecovery || !db.sqlShared ||
			old.MTC != nil || old.PoP != nil || oldState.Status != acme.StatusInvalid ||
			old.Status != acme.StatusInvalid || next.Status != acme.StatusValid ||
			old.CertificateID != "" || next.CertificateID == "" {
			return errors.New("invalid ACME order status transition")
		}
	}
	if next.Replaces != "" && oldState.Status != acme.StatusInvalid {
		tx.Cmp(orderReplacementTable, []byte(next.Replaces), []byte(next.ID))
		if next.Status == acme.StatusInvalid &&
			(oldState.Status == acme.StatusPending || oldState.Status == acme.StatusReady) &&
			next.MTC == nil {
			if err := db.reserveNoClassicOrSLHIntentContext(ctx, tx, next.ID); err != nil {
				return err
			}
			if next.PoP != nil {
				tx.Cmp(popTraceTable, []byte(next.ID), nil)
			}
			tx.Del(orderReplacementTable, []byte(next.Replaces))
		}
	}
	if next.terminalAt == nil &&
		(next.Status == acme.StatusValid || next.Status == acme.StatusInvalid) {
		return errors.New("terminal ACME order retention is unavailable")
	}
	records, err := encodeOrderV3(next, oldState.Revision+1,
		next.terminalAt, next.retainUntil)
	if err != nil || !bytes.Equal(records.core, old.coreRaw) {
		return errors.New("invalid ACME order transition")
	}
	indexKey, err := accountOrderIndexKey(old)
	if err != nil {
		return err
	}
	indexRaw, err := encodeOrderIndexV3(orderIndexV3FromRecords(
		orderV3Core(next), records.stateData))
	if err != nil {
		return err
	}
	lifecycleAdded, err := db.putOrderV3DetailTxContext(ctx, tx, orderLifecycleV3Table,
		next.ID, records.stateData.LifecycleHash,
		records.lifecycle)
	if err != nil {
		return err
	}
	problemAdded, err := db.putOrderV3DetailTxContext(ctx, tx, orderProblemV3Table,
		next.ID, records.stateData.ProblemHash,
		records.problem)
	if err != nil {
		return err
	}
	activeDelta := int64(0)
	if oldState.Status != acme.StatusValid &&
		oldState.Status != acme.StatusInvalid &&
		(next.Status == acme.StatusValid || next.Status == acme.StatusInvalid) {
		activeDelta = -1
	}
	bytesDelta := int64(len(records.state) - len(old.stateRaw) +
		len(indexRaw) - len(old.indexRaw) + lifecycleAdded + problemAdded)
	terminal := next.Status == acme.StatusValid ||
		next.Status == acme.StatusInvalid
	if err := db.updateOrderV3QuotaTxContext(ctx, tx, next, activeDelta,
		bytesDelta, false, !terminal); err != nil {
		return err
	}
	key := []byte(old.ID)
	tx.Cmp(orderStateV3Table, key, old.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, old.indexRaw)
	tx.Set(orderStateV3Table, key, records.state)
	tx.Set(accountOrderPageV3Table, indexKey, indexRaw)
	if db.sqlShared && (oldState.Status == acme.StatusValid ||
		oldState.Status == acme.StatusInvalid ||
		next.Status == acme.StatusValid ||
		next.Status == acme.StatusInvalid) {
		anchorKey, err := orderV3RetentionAnchorKey(old.ID)
		if err != nil {
			return err
		}
		tx.Del(orderV3MetaTable, anchorKey)
	}
	prependOrderV3MarkerCmp(tx)
	return nil
}

func validOrderV3Transition(old, next acme.Status) bool {
	switch old {
	case acme.StatusPending:
		return next == acme.StatusPending || next == acme.StatusReady ||
			next == acme.StatusInvalid
	case acme.StatusReady:
		return next == acme.StatusReady || next == acme.StatusProcessing ||
			next == acme.StatusInvalid
	case acme.StatusProcessing:
		return next == acme.StatusProcessing || next == acme.StatusValid ||
			next == acme.StatusInvalid
	case acme.StatusValid, acme.StatusInvalid:
		return next == old
	default:
		return false
	}
}

// setOrderV3Retention fixes the public order retention independently of the
// account and certificate lifecycles. An uncertain processing order has no
// terminal retention date and cannot be purged by this mechanism.
func (db *DB) setOrderV3Retention(ctx context.Context,
	order *dbOrder,
) error {
	if order == nil {
		return errors.New("invalid ACME order retention")
	}
	if order.Status != acme.StatusValid && order.Status != acme.StatusInvalid {
		order.terminalAt = nil
		order.retainUntil = nil
		return nil
	}
	if order.terminalAt != nil && order.retainUntil != nil {
		return nil
	}
	limits, policyRaw, err := db.readOrderV3LimitsContext(ctx)
	if err != nil {
		return err
	}
	order.policyRaw = policyRaw
	now, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	until := now.Add(limits.InvalidRetention)
	if order.Status == acme.StatusValid {
		if ctx == nil || ctx.Err() != nil || order.CertificateID == "" {
			return errors.New("valid ACME order has no certificate")
		}
		certificate, err := db.GetCertificate(ctx, order.CertificateID)
		if err != nil || certificate == nil || certificate.Leaf == nil ||
			certificate.AccountID != order.AccountID ||
			certificate.OrderID != order.ID {
			return errors.New("valid ACME order certificate is unavailable")
		}
		return db.setOrderV3RetentionFromCertificateAtContext(ctx, order,
			certificate, now)
	}
	order.terminalAt = &now
	order.retainUntil = &until
	return nil
}

func (db *DB) setOrderV3RetentionFromCertificate(order *dbOrder,
	certificate *acme.Certificate,
) error {
	return db.setOrderV3RetentionFromCertificateWithContext(
		context.Background(), order, certificate)
}

func (db *DB) setOrderV3RetentionFromCertificateWithContext(
	ctx context.Context, order *dbOrder, certificate *acme.Certificate,
) error {
	now, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	return db.setOrderV3RetentionFromCertificateAtContext(ctx, order,
		certificate, now)
}

func (db *DB) setOrderV3RetentionFromCertificateAt(order *dbOrder,
	certificate *acme.Certificate, now time.Time,
) error {
	return db.setOrderV3RetentionFromCertificateAtContext(context.Background(), order, certificate, now)
}

func (db *DB) setOrderV3RetentionFromCertificateAtContext(ctx context.Context, order *dbOrder,
	certificate *acme.Certificate, now time.Time,
) error {
	if order == nil || order.Status != acme.StatusValid ||
		certificate == nil || certificate.Leaf == nil ||
		certificate.AccountID != order.AccountID ||
		certificate.OrderID != order.ID ||
		order.CertificateID == "" {
		return errors.New("valid ACME order certificate is unavailable")
	}
	if order.terminalAt != nil && order.retainUntil != nil {
		return nil
	}
	limits, policyRaw, err := db.readOrderV3LimitsContext(ctx)
	if err != nil {
		return err
	}
	order.policyRaw = policyRaw
	minimum := limits.ValidMinimumRetention
	if minimum < defaultOrderV3Retention {
		minimum = defaultOrderV3Retention
	}
	until := now.Add(minimum)
	if certificate.Leaf.NotAfter.After(until) {
		until = certificate.Leaf.NotAfter
	}
	order.terminalAt = &now
	order.retainUntil = &until
	return nil
}
