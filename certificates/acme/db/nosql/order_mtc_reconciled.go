// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const maxMTCOrderReconciledBytes = 4 << 10

var mtcOrderReconciledPrefix = []byte("mtc-acme-reconciled-v1|")

type mtcOrderReconciled struct {
	Version         int               `json:"version"`
	OrderID         string            `json:"orderID"`
	AccountID       string            `json:"accountID"`
	ProvisionerID   string            `json:"provisionerID"`
	RequestID       [sha256.Size]byte `json:"requestID"`
	CSRHash         [sha256.Size]byte `json:"csrHash"`
	Status          acme.Status       `json:"status"`
	CertificateID   string            `json:"certificateID"`
	CertificateHash [sha256.Size]byte `json:"certificateHash"`
	Completion      effect.Claim      `json:"completion"`
	StateHash       [sha256.Size]byte `json:"stateHash"`
}

func mtcOrderReconciledKey(orderID string) ([]byte, error) {
	if !validAccountOrderID(orderID) {
		return nil, errors.New("invalid MTC reconciliation identity")
	}
	key := append(bytes.Clone(mtcOrderReconciledPrefix), orderID...)
	return key, nil
}

// MarkMTCOrderReconciled is called only after the exact journal reference was
// forgotten and its absence read back by the completion service. The ACME
// store cannot verify this bbolt fact inside its SQL transaction and trusts
// only that service caller for this cross-store ordering. It binds the
// observation to the terminal ACME state; cleanup refuses
// to delete a SQL MTC order without this marker. A crash before this call
// retains the order for explicit diagnosis rather than guessing success.
func (db *DB) MarkMTCOrderReconciled(ctx context.Context,
	ref ledger.ACMEOrderRef, completion effect.Claim,
	authorityStore authoritydb.AuthDB,
) error {
	if db == nil || !db.sqlShared || ctx == nil || ctx.Err() != nil ||
		!db.SharesAuthorityStore(authorityStore) ||
		!validAccountOrderID(ref.OrderID) ||
		!validAccountOrderID(ref.AccountID) ||
		!validAccountOrderProvisionerID(ref.ProvisionerID) ||
		ref.RequestID == [sha256.Size]byte{} ||
		ref.CSRHash == [sha256.Size]byte{} {
		return errors.New("MTC order reconciliation is unavailable")
	}
	owned, ok := authorityStore.(*authoritydb.DB)
	if !ok || owned == nil {
		return errors.New("MTC reconciliation authority store differs")
	}
	if err := owned.AuthorityFenceHealth(); err != nil {
		return err
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	order, err := db.getDBOrder(ctx, ref.OrderID)
	if err != nil {
		return err
	}
	if order.AccountID != ref.AccountID ||
		order.ProvisionerID != ref.ProvisionerID ||
		order.MTC == nil || !order.MTC.Valid() ||
		order.MTC.Origin != ref.Origin ||
		order.MTC.RequestID != ref.RequestID ||
		order.MTC.CSRHash != ref.CSRHash ||
		len(order.coreRaw) == 0 || len(order.stateRaw) == 0 ||
		len(order.indexRaw) == 0 {
		return errors.New("MTC reconciliation order differs")
	}
	marker := mtcOrderReconciled{
		Version: 1, OrderID: order.ID, AccountID: order.AccountID,
		ProvisionerID: order.ProvisionerID, RequestID: ref.RequestID,
		CSRHash: ref.CSRHash, Status: order.Status,
		CertificateID: order.CertificateID,
		StateHash:     sha256.Sum256(order.stateRaw),
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	switch order.Status {
	case acme.StatusValid:
		if order.CertificateID != "mtc-"+order.ID ||
			!completion.Valid() ||
			completion.Kind != ledger.SaveCompletedEffectKind {
			return errors.New("valid MTC reconciliation proof is unavailable")
		}
		certificate, err := db.GetCertificate(ctx, order.CertificateID)
		if err != nil || certificate == nil || certificate.Leaf == nil ||
			certificate.Leaf.SerialNumber == nil ||
			certificate.Leaf.SerialNumber.Sign() <= 0 ||
			certificate.Leaf.SerialNumber.BitLen() > 64 ||
			certificate.AccountID != order.AccountID ||
			certificate.OrderID != order.ID {
			return errors.New("valid MTC ACME certificate is unavailable")
		}
		wantClaim, result, err := ledger.CompletedCertificateEvidence(
			completion.Generation, ref.RequestID,
			certificate.Leaf.SerialNumber.Uint64(),
			certificate.Leaf.Raw)
		if err != nil || wantClaim != completion {
			return errors.New("valid MTC completion claim differs")
		}
		if err := owned.CompareCompletedMTCSQLEffectTx(tx,
			completion, sha256.Sum256(result)); err != nil {
			return err
		}
		if err := owned.CompareExactMTCCertificateTx(tx,
			certificate.Leaf.SerialNumber.String(),
			certificate.Leaf.Raw, order.ProvisionerID); err != nil {
			return err
		}
		getter, ok := db.db.(boundedPointGetter)
		if !ok {
			return errors.New("bounded MTC ACME certificate reads are unavailable")
		}
		now, err := db.orderNow(ctx)
		if err != nil {
			return err
		}
		if err := db.prepareExactMTCCertificateTx(tx, getter,
			order.CertificateID, certificate, now, true); err != nil {
			return err
		}
		marker.Completion = completion
		marker.CertificateHash = sha256.Sum256(certificate.Leaf.Raw)
	case acme.StatusInvalid:
		if order.CertificateID != "" || completion != (effect.Claim{}) {
			return errors.New("invalid MTC reconciliation has a certificate claim")
		}
		engaged, err := db.mtcOrderEngagementPresent(order.ID)
		if err != nil || engaged {
			return errors.New("invalid MTC order still has an engagement")
		}
	default:
		return errors.New("MTC order is not terminal")
	}
	key, err := mtcOrderReconciledKey(order.ID)
	if err != nil {
		return err
	}
	wire, err := marshalOrderJSON(marker,
		maxMTCOrderReconciledBytes)
	if err != nil {
		return err
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded MTC reconciliation reads are unavailable")
	}
	prior, err := getter.GetBounded(orderV3MetaTable, key,
		maxMTCOrderReconciledBytes)
	if err == nil {
		if !bytes.Equal(prior, wire) {
			return errors.New("MTC reconciliation marker differs")
		}
		return nil
	}
	if !nosql.IsErrNotFound(err) {
		return err
	}
	tx.Cmp(orderV3MetaTable, key, nil)
	tx.Set(orderV3MetaTable, key, wire)
	if err := db.db.Update(tx); err != nil {
		confirmed, readErr := getter.GetBounded(orderV3MetaTable,
			key, maxMTCOrderReconciledBytes)
		if readErr != nil || !bytes.Equal(confirmed, wire) {
			return err
		}
	}
	return nil
}

// reserveMTCReconciledForCleanup retains every SQL MTC terminal order until
// its exact journal reference was removed and this marker was committed.
// The marker is removed with the order; HSM engagement proofs are retained.
func (db *DB) reserveMTCReconciledForCleanup(ctx context.Context,
	tx *database.Tx, order *dbOrder,
) (bool, error) {
	if db == nil || !db.sqlShared || ctx == nil || ctx.Err() != nil ||
		tx == nil || order == nil ||
		order.MTC == nil || !order.MTC.Valid() ||
		len(order.stateRaw) == 0 {
		return false, errors.New("MTC cleanup reconciliation is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return false, errors.New("bounded MTC cleanup reads are unavailable")
	}
	key, err := mtcOrderReconciledKey(order.ID)
	if err != nil {
		return false, err
	}
	wire, err := getter.GetBounded(orderV3MetaTable, key,
		maxMTCOrderReconciledBytes)
	if nosql.IsErrNotFound(err) {
		return false, errors.New("MTC cleanup awaits offline reconciliation diagnosis")
	}
	if err != nil {
		return false, err
	}
	var marker mtcOrderReconciled
	if canonicalOrderJSON(wire, &marker,
		maxMTCOrderReconciledBytes) != nil ||
		marker.Version != 1 || marker.OrderID != order.ID ||
		marker.AccountID != order.AccountID ||
		marker.ProvisionerID != order.ProvisionerID ||
		marker.RequestID != order.MTC.RequestID ||
		marker.CSRHash != order.MTC.CSRHash ||
		marker.Status != order.Status ||
		marker.CertificateID != order.CertificateID ||
		marker.StateHash != sha256.Sum256(order.stateRaw) {
		return false, errors.New("MTC cleanup reconciliation marker differs")
	}
	if order.Status == acme.StatusValid {
		if marker.CertificateHash == [sha256.Size]byte{} ||
			!marker.Completion.Valid() ||
			marker.Completion.Kind != ledger.SaveCompletedEffectKind {
			return false, errors.New("valid MTC cleanup proof is unavailable")
		}
		certificate, err := db.GetCertificate(ctx, order.CertificateID)
		if err != nil || certificate == nil || certificate.Leaf == nil ||
			certificate.Leaf.SerialNumber == nil ||
			certificate.Leaf.SerialNumber.Sign() <= 0 ||
			certificate.Leaf.SerialNumber.BitLen() > 64 ||
			certificate.AccountID != order.AccountID ||
			certificate.OrderID != order.ID ||
			sha256.Sum256(certificate.Leaf.Raw) != marker.CertificateHash {
			return false, errors.New("valid MTC cleanup certificate differs")
		}
		wantClaim, _, err := ledger.CompletedCertificateEvidence(
			marker.Completion.Generation, marker.RequestID,
			certificate.Leaf.SerialNumber.Uint64(),
			certificate.Leaf.Raw)
		if err != nil || wantClaim != marker.Completion {
			return false, errors.New("valid MTC cleanup claim differs")
		}
	} else if order.Status == acme.StatusInvalid {
		if marker.CertificateHash != [sha256.Size]byte{} ||
			marker.Completion != (effect.Claim{}) {
			return false, errors.New("invalid MTC cleanup proof differs")
		}
	} else {
		return false, errors.New("MTC cleanup requires a terminal order")
	}
	tx.Cmp(orderV3MetaTable, key, wire)
	tx.Del(orderV3MetaTable, key)
	return true, nil
}
