// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

var classicSQLCARegistryTable = []byte("classic_sql_ca_certificates_v1")
var classicSQLCALeafTable = []byte("x509_certs")
var classicSQLCADataTable = []byte("x509_certs_data")

const maxClassicSQLCAAttributionBytes = 4 << 10

// readClassicSQLCAReceipt checks the CA registry and its leaf and attribution
// in the same shared SQL backend as the ACME intent. A caller's assertion of
// CA persistence is never sufficient to publish the order.
func (db *DB) readClassicSQLCAReceipt(result acme.ClassicSQLRecoveredResult,
	getter boundedPointGetter,
) (registry, leaf, attribution []byte, err error) {
	if acme.ValidateClassicSQLRecoveredResult(result) != nil {
		return nil, nil, nil, errors.New("invalid classic SQL signed result")
	}
	expected := authoritydb.ClassicSQLCACertificate{
		OrderID: result.OrderID, AccountID: result.AccountID,
		ProvisionerID: result.ProvisionerID, CSRHash: result.CSRHash,
		IssuerFingerprint: result.IssuerFingerprint, Serial: result.Serial,
		IntentDigest: result.IntentDigest, ChainDER: result.ChainDER,
		CertificateDataJSON: result.CertificateDataJSON,
	}
	checkDigest, err := authoritydb.ClassicSQLCARecordDigest(expected)
	if err != nil {
		return nil, nil, nil, err
	}
	key := []byte(result.Serial)
	registry, err = getter.GetBounded(classicSQLCARegistryTable,
		key, maxClassicSQLResultRecordBytes)
	if err != nil || sha256.Sum256(registry) != checkDigest {
		return nil, nil, nil, errors.New("classic SQL CA registry differs from result")
	}
	leaf, err = getter.GetBounded(classicSQLCALeafTable,
		key, len(result.ChainDER[0]))
	if err != nil || !bytes.Equal(leaf, result.ChainDER[0]) {
		return nil, nil, nil, errors.New("classic SQL CA leaf differs from result")
	}
	attribution, err = getter.GetBounded(classicSQLCADataTable,
		key, maxClassicSQLCAAttributionBytes)
	if err != nil || !bytes.Equal(attribution, result.CertificateDataJSON) {
		return nil, nil, nil, errors.New("classic SQL CA attribution differs from result")
	}
	return registry, leaf, attribution, nil
}

func classicSQLCertificateFromResult(
	result acme.ClassicSQLRecoveredResult,
) (*acme.Certificate, error) {
	if len(result.ChainDER) < 2 {
		return nil, errors.New("classic SQL result has no complete chain")
	}
	chain := make([]*x509.Certificate, 0, len(result.ChainDER))
	for _, der := range result.ChainDER {
		certificate, err := x509.ParseCertificate(der)
		if err != nil || certificate == nil || !bytes.Equal(certificate.Raw, der) {
			return nil, errors.New("classic SQL recovered chain is invalid")
		}
		chain = append(chain, certificate)
	}
	idSource := sha256.Sum256(append([]byte(result.OrderID+"|"),
		result.IntentDigest[:]...))
	return &acme.Certificate{
		ID: hex.EncodeToString(idSource[:]), AccountID: result.AccountID,
		OrderID: result.OrderID, Leaf: chain[0], Intermediates: chain[1:],
	}, nil
}

func (db *DB) verifyPublishedClassicSQLResult(order *dbOrder,
	result acme.ClassicSQLRecoveredResult,
	certificate *acme.Certificate, getter boundedPointGetter,
) error {
	if order == nil || order.Status != acme.StatusValid ||
		order.CertificateID != certificate.ID ||
		order.AccountID != result.AccountID ||
		order.ProvisionerID != result.ProvisionerID ||
		certificate.Leaf.SerialNumber.String() != result.Serial {
		return errors.New("classic SQL published order differs from result")
	}
	storedRaw, err := getter.GetBounded(certTable, []byte(certificate.ID),
		maxClassicSQLCertificateRecordBytes)
	if err != nil {
		return err
	}
	stored, err := decodeDBCertificate(certificate.ID, storedRaw)
	if err != nil || stored == nil || stored.AccountID != result.AccountID ||
		stored.OrderID != result.OrderID ||
		len(stored.Intermediates) != len(certificate.Intermediates) ||
		!bytes.Equal(stored.Leaf.Raw, certificate.Leaf.Raw) {
		return errors.New("classic SQL published certificate differs from result")
	}
	for index, intermediate := range stored.Intermediates {
		if !bytes.Equal(intermediate.Raw, certificate.Intermediates[index].Raw) {
			return errors.New("classic SQL published chain differs from result")
		}
	}
	indexRaw, err := getter.GetBounded(certBySerialTable,
		[]byte(result.Serial), classicOwnerRecordLimit)
	if err != nil {
		return err
	}
	var serial dbSerial
	if json.Unmarshal(indexRaw, &serial) != nil ||
		serial.Serial != result.Serial ||
		serial.CertificateID != certificate.ID {
		return errors.New("classic SQL published serial differs")
	}
	return nil
}

// PublishClassicSQLSignedResult publishes only a previously registered exact
// result that has also been read back from the CA store. It never signs.
// The original immutable intent and result remain as the recovery tombstone.
// Account deactivation after reservation does not erase that issuance fact.
func (db *DB) PublishClassicSQLSignedResult(ctx context.Context,
	orderID string,
) (*acme.Order, error) {
	if !validClassicSQLContext(db, ctx) || !validAccountOrderID(orderID) {
		return nil, errors.New("classic SQL publication is unavailable")
	}
	active, err := db.orderV3Active()
	if err != nil || !active {
		return nil, errors.New("classic SQL publication requires the v3 order schema")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded classic SQL publication reads are unavailable")
	}
	intent, intentRaw, err := db.readClassicSQLIntent(orderID)
	if err != nil {
		return nil, err
	}
	resultRecord, resultRaw, err := db.readClassicSQLResult(orderID)
	if err != nil {
		return nil, err
	}
	result, err := classicSQLRecoveredView(intent, resultRecord)
	if err != nil {
		return nil, err
	}
	startRaw, err := db.readClassicSQLStart(orderID)
	var started classicSQLStartRecord
	if err != nil || json.Unmarshal(startRaw, &started) != nil ||
		started.IntentDigest != result.IntentDigest {
		return nil, errors.New("classic SQL signing start differs from result")
	}
	registry, leaf, attribution, err := db.readClassicSQLCAReceipt(result,
		getter)
	if err != nil {
		return nil, err
	}
	certificate, err := classicSQLCertificateFromResult(result)
	if err != nil {
		return nil, err
	}
	order, err := db.loadOrderV3(ctx, orderID)
	if err != nil || order == nil || order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID ||
		order.MTC != nil || order.PoP != nil {
		return nil, errors.New("classic SQL order differs from its intent")
	}
	publicOrder, err := dbOrderToACME(order)
	if err != nil ||
		acme.ValidateClassicSQLIssuedOrder(publicOrder, result) != nil {
		return nil, errors.New("classic SQL signed leaf differs from order")
	}
	if order.Status == acme.StatusValid {
		if err := db.verifyPublishedClassicSQLResult(order,
			result, certificate, getter); err != nil {
			return nil, err
		}
		return dbOrderToACME(order)
	}
	if order.Status != acme.StatusProcessing || order.CertificateID != "" {
		return nil, errors.New("classic SQL order is not processing")
	}
	if resultRecord.Version != classicSQLClaimResultVersion {
		return nil, acme.ErrClassicFinalizationUncertain
	}
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(intent.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != intent.AccountID ||
		account.ProvisionerID != intent.ProvisionerID {
		return nil, errors.New("classic SQL account identity changed")
	}
	serialRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		[]byte(intent.Serial), classicOwnerRecordLimit)
	if err != nil {
		return nil, err
	}
	var serial classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRaw, &serial) != nil ||
		serial.Version != 1 || serial.OrderID != intent.OrderID ||
		serial.Serial != intent.Serial ||
		serial.IssuerFingerprint != intent.IssuerFingerprint {
		return nil, errors.New("classic SQL serial reservation changed")
	}
	certRecord, actualSerial, err := certificateRecord(certificate)
	if err != nil || actualSerial != result.Serial {
		return nil, errors.New("classic SQL certificate record differs")
	}
	certRaw, err := json.Marshal(certRecord)
	if err != nil || len(certRaw) > maxClassicSQLCertificateRecordBytes {
		return nil, errors.New("classic SQL ACME certificate exceeds storage limit")
	}
	serialIndex, err := json.Marshal(&dbSerial{
		Serial: result.Serial, CertificateID: certificate.ID,
	})
	if err != nil || len(serialIndex) > classicOwnerRecordLimit {
		return nil, errors.New("classic SQL serial index exceeds storage limit")
	}
	next := order.clone()
	next.Status = acme.StatusValid
	next.CertificateID = certificate.ID
	if err := db.setOrderV3RetentionFromCertificateWithContext(ctx,
		next, certificate); err != nil {
		return nil, err
	}
	tx := new(database.Tx)
	if err := db.transitionOrderV3Tx(tx, order, next); err != nil {
		return nil, err
	}
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(accountTable, []byte(intent.AccountID), accountRaw)
	tx.Cmp(classicFinalizationTable, []byte(orderID), intentRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(orderID), resultRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(orderID), startRaw)
	tx.Cmp(classicFinalizationSerialTable,
		[]byte(result.Serial), serialRaw)
	tx.Cmp(classicSQLCARegistryTable, []byte(result.Serial), registry)
	tx.Cmp(classicSQLCALeafTable, []byte(result.Serial), leaf)
	tx.Cmp(classicSQLCADataTable, []byte(result.Serial), attribution)
	tx.Cmp(certTable, []byte(certificate.ID), nil)
	tx.Cmp(certBySerialTable, []byte(result.Serial), nil)
	tx.Set(certTable, []byte(certificate.ID), certRaw)
	tx.Set(certBySerialTable, []byte(result.Serial), serialIndex)
	if err := db.db.Update(tx); err != nil {
		current, readErr := db.loadOrderV3(ctx, orderID)
		if readErr == nil && current != nil && current.Status == acme.StatusValid &&
			db.verifyPublishedClassicSQLResult(current,
				result, certificate, getter) == nil {
			return dbOrderToACME(current)
		}
		return nil, fmt.Errorf("classic SQL publication effect is uncertain: %w", err)
	}
	return dbOrderToACME(next)
}
