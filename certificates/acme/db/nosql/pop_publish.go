// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// PublishPoPCertificate writes the PoP certificate, serial index, order and
// slot removal in one transaction. Classic ACME certificate writes are not
// changed. The signed chain must exactly match the durable pre-storage trace.
func (db *DB) PublishPoPCertificate(ctx context.Context, accountID,
	provisionerID, orderID, token string, cert *acme.Certificate,
) (*acme.Order, error) {
	return db.publishPoPCertificate(ctx, accountID, provisionerID,
		orderID, token, cert, false)
}

func (db *DB) publishPoPCertificate(ctx context.Context, accountID,
	provisionerID, orderID, token string, cert *acme.Certificate,
	recovery bool,
) (*acme.Order, error) {
	return retryPoPSQLConflict(ctx, db, func() (*acme.Order, error) {
		return db.publishPoPCertificateOnce(ctx, accountID,
			provisionerID, orderID, token, cert, recovery)
	})
}

func (db *DB) publishPoPCertificateOnce(ctx context.Context, accountID,
	provisionerID, orderID, token string, cert *acme.Certificate,
	recovery bool,
) (*acme.Order, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if db == nil || ctx == nil || accountID == "" ||
		provisionerID == "" || orderID == "" ||
		(!recovery && token == "") ||
		cert == nil || cert.Leaf == nil || len(cert.Intermediates) == 0 ||
		cert.AccountID != accountID || cert.OrderID != orderID ||
		cert.Leaf.SerialNumber == nil {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"invalid PoP certificate publication")
	}
	chainDER := make([][]byte, 0, len(cert.Intermediates)+1)
	chainDER = append(chainDER, cert.Leaf.Raw)
	intermediatePEM := make([]byte, 0)
	for _, issuer := range cert.Intermediates {
		if issuer == nil || len(issuer.Raw) == 0 {
			return nil, acme.NewError(acme.ErrorMalformedType,
				"invalid PoP issuer chain")
		}
		chainDER = append(chainDER, issuer.Raw)
		intermediatePEM = append(intermediatePEM,
			pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: issuer.Raw,
			})...)
	}
	encodedDER, err := json.Marshal(chainDER)
	if err != nil {
		return nil, err
	}
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return nil, err
	}
	defer db.clearPoPSQLGeneration()
	if db.popPoisoned || !db.popReady ||
		(recovery && db.popFinalizers[orderID] != "") ||
		(!recovery && !db.poPFinalizerOwns(orderID, token)) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP finalizer is no longer authorized")
	}
	account, accountRaw, err := db.readPoPAccountForMutation(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if account.Status != acme.StatusValid {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account is inactive")
	}
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID ||
		order.ProvisionerID != provisionerID ||
		!accountMatchesPoPProvisioner(account, provisionerID, order.PoP) ||
		order.Status != acme.StatusProcessing ||
		!bytes.Equal(cert.Leaf.RawSubjectPublicKeyInfo,
			order.PoP.SubjectSPKI) || cert.Leaf.IsCA ||
		cert.Leaf.KeyUsage != x509.KeyUsageKeyEncipherment ||
		composite.CheckKEMIssuer(cert.Leaf, cert.Intermediates[0]) != nil ||
		!popRecoveryIdentityMatches(order, cert.Leaf) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP certificate is no longer authorized")
	}
	key, err := mlkem.ParseSPKI(cert.Leaf.RawSubjectPublicKeyInfo)
	if err != nil || key.Profile() != order.PoP.Profile {
		return nil, acme.NewErrorISE("PoP certificate subject key changed")
	}
	trace, err := db.readPoPTraceContext(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if !trace.matchesOrder(order) || trace.Phase != popTraceStored ||
		!trace.Engaged || trace.StoredAt.IsZero() ||
		trace.AccountID != accountID ||
		trace.ProvisionerID != provisionerID ||
		(!recovery && trace.FinalizerID != token) ||
		trace.Serial != cert.Leaf.SerialNumber.String() ||
		trace.Decision.IssuerFingerprint != sha256.Sum256(cert.Intermediates[0].Raw) ||
		trace.DERHash != sha256.Sum256(encodedDER) {
		return nil, acme.NewErrorISE("PoP signed trace does not match certificate")
	}
	storedDER, err := db.getBoundedContext(ctx, popTraceDERTable, []byte(orderID),
		2*composite.MaxTransportChainDERBytes)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(storedDER, encodedDER) {
		return nil, acme.NewErrorISE("PoP signed DER is unavailable or changed")
	}
	challenge, slot, err := db.activePoPChallenge(ctx, order)
	if err != nil {
		return nil, err
	}
	if slot != trace.Slot ||
		challenge.Status != acme.StatusValid ||
		len(challenge.PoPVerifier) != 0 {
		return nil, acme.NewErrorISE("PoP proof state is inconsistent")
	}
	if _, err := db.getBoundedContext(ctx, certBySerialTable,
		[]byte(trace.Serial), 1); !nosql.IsErrNotFound(err) {
		if err == nil {
			return nil, acme.NewErrorISE("PoP certificate serial already exists")
		}
		return nil, err
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, err
	}
	completion := now
	if order.Assignment != nil {
		completion = trace.ResultObservedAt
		if completion.IsZero() {
			return nil, acme.NewErrorISE("PoP registry result observation is unavailable")
		}
	}
	if !completion.Before(order.ExpiresAt) {
		if err := db.reconcilePoPSlot(ctx, slot, now, false); err != nil {
			return nil, err
		}
		return nil, acme.NewError(acme.ErrorOrderNotReadyType, "PoP order expired before publication")
	}
	ready, err := db.poPAuthorizationsReady(ctx, order, nil)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType, "PoP authorization unavailable before publication")
	}
	cert.ID = "pop-" + orderID
	if _, err := db.getBoundedContext(ctx, certTable, []byte(cert.ID), 1); !nosql.IsErrNotFound(err) {
		if err == nil {
			return nil, acme.NewErrorISE("PoP certificate ID already exists")
		}
		return nil, err
	}
	accountSlots, err := db.readPoPAccountSlotsContext(ctx, accountID, db.popCapacity)
	if err != nil {
		return nil, err
	}
	accountSlots, err = removePoPAccountSlot(accountSlots, popAccountRef{
		Slot: slot, OrderID: orderID, ChallengeID: challenge.ID,
	})
	if err != nil {
		return nil, err
	}
	next := order.clone()
	next.Status = acme.StatusValid
	next.CertificateID = cert.ID
	certificateRecord := dbCert{
		ID: cert.ID, AccountID: accountID, OrderID: orderID,
		CreatedAt: clock.Now().UTC(),
		Leaf: pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: cert.Leaf.Raw,
		}),
		Intermediates: intermediatePEM,
	}
	tx := new(database.Tx)
	tx.Cmp(certTable, []byte(cert.ID), nil)
	tx.Cmp(certBySerialTable, []byte(trace.Serial), nil)
	if err := db.fencePoPRevisionContext(ctx, tx, trace); err != nil {
		return nil, err
	}
	if db.sqlShared {
		tx.Cmp(accountTable, []byte(accountID), accountRaw)
		if order.Assignment == nil {
			tx.AssertBeforeServerTime(order.ExpiresAt)
		}
	}
	for _, record := range []struct {
		table []byte
		key   string
		value any
	}{
		{certTable, cert.ID, certificateRecord},
		{certBySerialTable, trace.Serial, dbSerial{
			Serial: trace.Serial, CertificateID: cert.ID,
		}},
		{popAccountActiveTable, accountID, accountSlots},
	} {
		encoded, err := json.Marshal(record.value)
		if err != nil {
			return nil, err
		}
		tx.Set(record.table, []byte(record.key), encoded)
	}
	if err := db.putPoPOrderTransitionTxWithContext(ctx, tx,
		next, cert); err != nil {
		return nil, err
	}
	if err := trace.compareSerial(tx); err != nil {
		return nil, err
	}
	tx.Del(popActiveTable, popSlotKey(slot))
	tx.Del(popTraceTable, []byte(orderID))
	tx.Del(popTraceDERTable, []byte(orderID))
	if err := db.updatePoPAtomicContext(ctx, tx); err != nil {
		return nil, err
	}
	return db.getPoPOrder(ctx, orderID)
}
