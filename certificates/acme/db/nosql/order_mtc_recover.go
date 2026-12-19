// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// RecoverIssuedMTCOrder records the historical result of an already completed
// MTC SQL issuance. The caller must have verified the DER and issuer chain;
// this method independently compares the exact authority certificate and SQL
// persistence effect before changing a processing or invalid order. It grants no new
// signature or account authorization.
func (db *DB) RecoverIssuedMTCOrder(ctx context.Context,
	orderID, accountID, provisionerID string,
	binding acme.MTCOrderBinding, certificate *acme.Certificate,
	completed effect.Claim, authorityStore authoritydb.AuthDB,
) (*acme.Order, error) {
	if db == nil || ctx == nil || ctx.Err() != nil || !db.sqlShared ||
		!db.SharesAuthorityStore(authorityStore) || !binding.Valid() ||
		!validAccountOrderID(orderID) ||
		!validAccountOrderID(accountID) ||
		!validAccountOrderProvisionerID(provisionerID) ||
		certificate == nil || certificate.Leaf == nil ||
		certificate.Leaf.SerialNumber == nil ||
		certificate.Leaf.SerialNumber.Sign() <= 0 ||
		certificate.Leaf.SerialNumber.BitLen() > 64 ||
		len(certificate.Leaf.Raw) == 0 ||
		certificate.AccountID != accountID ||
		certificate.OrderID != orderID || !completed.Valid() ||
		completed.Kind != ledger.SaveCompletedEffectKind {
		return nil, acme.NewErrorISE("historical MTC issuance proof is unavailable")
	}
	owned, ok := authorityStore.(*authoritydb.DB)
	if !ok || owned == nil {
		return nil, acme.NewErrorISE("historical MTC authority store differs")
	}
	serial := certificate.Leaf.SerialNumber.String()
	wantClaim, wantResult, err := ledger.CompletedCertificateEvidence(
		completed.Generation, binding.RequestID,
		certificate.Leaf.SerialNumber.Uint64(), certificate.Leaf.Raw)
	if err != nil || completed != wantClaim {
		return nil, acme.NewErrorISE("historical MTC persistence effect differs")
	}

	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	old, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if old.AccountID != accountID || old.ProvisionerID != provisionerID ||
		old.MTC == nil || !old.MTC.Valid() || *old.MTC != binding {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"historical MTC order binding differs")
	}
	certificateID := "mtc-" + orderID
	if old.Status != acme.StatusInvalid &&
		old.Status != acme.StatusProcessing {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"MTC order is not eligible for historical recovery")
	}
	if old.CertificateID != "" || len(old.coreRaw) == 0 ||
		len(old.stateRaw) == 0 || len(old.indexRaw) == 0 {
		return nil, acme.NewErrorISE("historical MTC order state is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded ACME account reads are unavailable")
	}
	accountRaw, err := getter.GetBounded(accountTable, []byte(accountID),
		maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, err
	}
	var account dbAccount
	if canonicalOrderJSON(accountRaw, &account,
		maxClassicSQLAccountRecordBytes) != nil ||
		account.ID != accountID ||
		account.ProvisionerID != provisionerID ||
		(account.Status != acme.StatusValid &&
			account.Status != acme.StatusDeactivated) {
		return nil, acme.NewErrorISE("historical MTC account state is unavailable")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(accountTable, []byte(accountID), accountRaw)
	if err := owned.CompareCompletedMTCSQLEffectTx(tx, completed,
		sha256.Sum256(wantResult)); err != nil {
		return nil, err
	}
	if err := owned.CompareExactMTCCertificateTx(tx, serial,
		certificate.Leaf.Raw, provisionerID); err != nil {
		return nil, err
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, err
	}
	if err := db.prepareExactMTCCertificateTx(tx, getter,
		certificateID, certificate, now, false); err != nil {
		return nil, err
	}
	nu := old.clone()
	nu.Status = acme.StatusValid
	nu.CertificateID = certificateID
	nu.Error = nil
	nu.terminalAt = nil
	nu.retainUntil = nil
	if err := db.setOrderV3RetentionFromCertificateAt(
		nu, certificate, now); err != nil {
		return nil, err
	}
	if err := db.transitionOrderV3TxWithRecovery(tx, old, nu, true); err != nil {
		return nil, err
	}
	if err := orderMTCRecoveryComparisonsFirst(tx); err != nil {
		return nil, err
	}
	if err := db.db.Update(tx); err != nil {
		latest, readErr := db.getDBOrder(ctx, orderID)
		if readErr != nil || latest.Status != acme.StatusValid ||
			latest.CertificateID != certificateID ||
			latest.MTC == nil || *latest.MTC != binding {
			return nil, err
		}
		stored, certErr := db.GetCertificate(ctx, certificateID)
		if certErr != nil || stored == nil || stored.Leaf == nil ||
			stored.AccountID != accountID || stored.OrderID != orderID ||
			!bytes.Equal(stored.Leaf.Raw, certificate.Leaf.Raw) {
			return nil, err
		}
		if proofErr := owned.CompareCompletedMTCSQLEffectTx(
			new(database.Tx), completed,
			sha256.Sum256(wantResult)); proofErr != nil {
			return nil, err
		}
	}
	return db.GetOrder(ctx, orderID)
}

// prepareExactMTCCertificateTx keeps the ACME certificate, serial index and
// recovered order in one transaction. An existing row must match exactly;
// no partial certificate remains if the order CAS is refused.
func (db *DB) prepareExactMTCCertificateTx(tx *database.Tx,
	getter boundedPointGetter, id string,
	certificate *acme.Certificate, now time.Time,
	requireExisting bool,
) error {
	if tx == nil || getter == nil || !validAccountOrderID(id) ||
		certificate == nil || certificate.Leaf == nil || now.IsZero() {
		return errors.New("historical MTC ACME certificate is unavailable")
	}
	for _, intermediate := range certificate.Intermediates {
		if intermediate == nil || len(intermediate.Raw) == 0 {
			return errors.New("historical MTC issuer chain is incomplete")
		}
	}
	input := *certificate
	input.ID = id
	record, serial, err := certificateRecord(&input)
	if err != nil {
		return err
	}
	record.CreatedAt = now
	wire, err := marshalOrderJSON(record,
		maxClassicSQLCertificateRecordBytes)
	if err != nil {
		return err
	}
	key := []byte(id)
	prior, err := getter.GetBounded(certTable, key,
		maxClassicSQLCertificateRecordBytes)
	if nosql.IsErrNotFound(err) {
		if requireExisting {
			return errors.New("historical MTC ACME certificate is absent")
		}
		tx.Cmp(certTable, key, nil)
		tx.Set(certTable, key, wire)
	} else if err != nil {
		return err
	} else {
		var stored dbCert
		if canonicalOrderJSON(prior, &stored,
			maxClassicSQLCertificateRecordBytes) != nil ||
			stored.ID != id ||
			stored.AccountID != certificate.AccountID ||
			stored.OrderID != certificate.OrderID ||
			!bytes.Equal(stored.Leaf, record.Leaf) ||
			!bytes.Equal(stored.Intermediates, record.Intermediates) {
			return errors.New("historical MTC ACME certificate differs")
		}
		tx.Cmp(certTable, key, prior)
	}
	serialIndex := dbSerial{Serial: serial, CertificateID: id}
	serialWire, err := marshalOrderJSON(serialIndex, classicOwnerRecordLimit)
	if err != nil {
		return err
	}
	serialKey := []byte(serial)
	prior, err = getter.GetBounded(certBySerialTable, serialKey,
		classicOwnerRecordLimit)
	if nosql.IsErrNotFound(err) {
		if requireExisting {
			return errors.New("historical MTC ACME serial is absent")
		}
		tx.Cmp(certBySerialTable, serialKey, nil)
		tx.Set(certBySerialTable, serialKey, serialWire)
	} else if err != nil {
		return err
	} else {
		var stored dbSerial
		if canonicalOrderJSON(prior, &stored,
			classicOwnerRecordLimit) != nil ||
			stored != serialIndex {
			return errors.New("historical MTC ACME serial belongs elsewhere")
		}
		tx.Cmp(certBySerialTable, serialKey, prior)
	}
	return nil
}

func orderMTCRecoveryComparisonsFirst(tx *database.Tx) error {
	if tx == nil || len(tx.Operations) == 0 {
		return errors.New("historical MTC transaction is unavailable")
	}
	operations := tx.Operations
	tx.Operations = nil
	for _, operation := range operations {
		if operation == nil {
			return errors.New("historical MTC transaction contains a nil operation")
		}
		if operation.Cmd == database.CmpOrRollback {
			tx.Operations = append(tx.Operations, operation)
		}
	}
	for _, operation := range operations {
		switch operation.Cmd {
		case database.CmpOrRollback:
		case database.Set, database.Delete:
			tx.Operations = append(tx.Operations, operation)
		default:
			return errors.New("historical MTC transaction has an unsupported operation")
		}
	}
	return nil
}
