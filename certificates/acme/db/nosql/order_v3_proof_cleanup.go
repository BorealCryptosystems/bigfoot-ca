// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type orderV3ProofRow struct {
	table []byte
	key   []byte
	value []byte
	keep  bool
}

func (db *DB) optionalOrderV3ProofRow(getter boundedPointGetter,
	table []byte, key string, limit int,
) (orderV3ProofRow, bool, error) {
	value, err := getter.GetBounded(table, []byte(key), limit)
	if nosql.IsErrNotFound(err) {
		return orderV3ProofRow{}, false, nil
	}
	if err != nil || len(value) == 0 {
		return orderV3ProofRow{}, false,
			errors.New("ACME order proof read is unavailable")
	}
	return orderV3ProofRow{
		table: table, key: []byte(key), value: value,
	}, true, nil
}

// deleteRetainedOrderV3ProofTx releases an order's conservative proof charge
// only when all surviving finalization rows are terminal and their exact
// certificate is independently available. CA certificate, revocation,
// lifecycle, replay and ledger records are deliberately outside this purge.
// Any uncertain or inconsistent proof leaves the order and its quota intact.
func (db *DB) deleteRetainedOrderV3ProofTx(ctx context.Context,
	tx *database.Tx, order *dbOrder, getter boundedPointGetter,
) (int64, bool, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || order == nil ||
		(order.Status != acme.StatusValid && order.Status != acme.StatusInvalid) {
		return 0, false, errors.New("invalid ACME proof cleanup")
	}
	reservation, present, err := db.optionalOrderV3ProofRow(getter,
		orderV3ProofReservationTable, order.ID, maxOrderV3QuotaRecordBytes)
	if err != nil || !present {
		return 0, false, errors.New("ACME order proof reservation is absent")
	}
	record, err := readOrderV3ProofReservation(reservation.value, order)
	if err != nil {
		return 0, false, err
	}
	rows := []orderV3ProofRow{reservation}
	classic, hasClassic, err := db.optionalOrderV3ProofRow(getter,
		classicFinalizationTable, order.ID, maxClassicSQLIntentRecordBytes)
	if err != nil {
		return 0, false, err
	}
	if hasClassic {
		if order.Status != acme.StatusValid {
			return 0, false, nil
		}
		classicRows, err := db.retainedClassicProofRows(order, classic,
			getter)
		if err != nil {
			return 0, false, err
		}
		rows = append(rows, classicRows...)
	} else {
		for _, table := range [][]byte{
			classicFinalizationResultTable,
			classicFinalizationStartedTable,
		} {
			_, present, err := db.optionalOrderV3ProofRow(getter,
				table, order.ID, maxClassicSQLResultRecordBytes)
			if err != nil || present {
				return 0, false, errors.New("orphaned classic order proof")
			}
		}
	}
	slhIntent, hasSLHIntent, err := db.optionalOrderV3ProofRow(getter,
		slhFinalizationTable, order.ID, maxSLHIntentRecordBytes)
	if err != nil {
		return 0, false, err
	}
	if hasSLHIntent {
		_ = slhIntent
		return 0, false, nil
	}
	slhResult, hasSLHResult, err := db.optionalOrderV3ProofRow(getter,
		slhFinalizationResultTable, order.ID, maxSLHResultRecordBytes)
	if err != nil {
		return 0, false, err
	}
	if hasSLHResult {
		if hasClassic || order.Status != acme.StatusValid ||
			db.verifyRetainedSLHProof(order, slhResult.value,
				getter) != nil {
			return 0, false, nil
		}
		if _, err := getter.GetBounded(slhProcessingResultIndexTable,
			[]byte(order.ID), maxSLHProcessingIndexBytes); !nosql.IsErrNotFound(err) {
			return 0, false, errors.New("terminal SLH result remains indexed")
		}
		result, _, err := db.readSLHSignedResult(order.ID)
		if err != nil {
			return 0, false, err
		}
		_, serialReserved, err := db.optionalOrderV3ProofRow(getter,
			slhFinalizationSerialTable, result.Serial,
			maxAccountOrderIDBytes)
		if err != nil || serialReserved {
			return 0, false, errors.New("terminal SLH serial remains reserved")
		}
		rows = append(rows, slhResult)
		certificateRaw, err := getter.GetBounded(certTable,
			[]byte(order.CertificateID), maxClassicSQLCertificateRecordBytes)
		if err != nil {
			return 0, false, err
		}
		rows = append(rows, orderV3ProofRow{
			table: certTable, key: []byte(order.CertificateID),
			value: certificateRaw, keep: true,
		})
		serialIndexRaw, err := getter.GetBounded(certBySerialTable,
			[]byte(result.Serial), classicOwnerRecordLimit)
		if err != nil {
			return 0, false, err
		}
		var serialIndex dbSerial
		if json.Unmarshal(serialIndexRaw, &serialIndex) != nil ||
			serialIndex.Serial != result.Serial ||
			serialIndex.CertificateID != order.CertificateID {
			return 0, false, errors.New("SLH certificate serial index differs")
		}
		rows = append(rows, orderV3ProofRow{
			table: certBySerialTable, key: []byte(result.Serial),
			value: serialIndexRaw, keep: true,
		})
	}
	for _, entry := range []struct {
		table []byte
		bound int
	}{
		{popTraceTable, maxPoPTraceBytes},
		{popTraceDERTable, 2 * composite.MaxTransportChainDERBytes},
	} {
		_, present, err := db.optionalOrderV3ProofRow(getter,
			entry.table, order.ID, entry.bound)
		if err != nil {
			return 0, false, err
		}
		if present {
			return 0, false, nil
		}
	}
	charge := int64(record.ReservedBytes) +
		int64(len(reservation.key)+len(reservation.value))
	for _, row := range rows {
		tx.Cmp(row.table, row.key, row.value)
		if !row.keep {
			tx.Del(row.table, row.key)
		}
	}
	return charge, true, nil
}

func (db *DB) retainedClassicProofRows(order *dbOrder,
	intentRow orderV3ProofRow, getter boundedPointGetter,
) ([]orderV3ProofRow, error) {
	var header struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(intentRow.value, &header) != nil {
		return nil, errors.New("classic proof intent is malformed")
	}
	var serial string
	var issuerFingerprint [32]byte
	var resultRaw, startRaw []byte
	var operationRow *orderV3ProofRow
	var registry, leaf, attribution []byte
	publicOrder, err := dbOrderToACME(order)
	if err != nil {
		return nil, err
	}
	switch header.Version {
	case 1:
		intent, _, err := db.readClassicLocalIntent(order.ID)
		if err != nil {
			return nil, err
		}
		result, raw, err := db.readClassicLocalResult(order.ID)
		if err != nil || !result.CompletedBeforeExpiry {
			return nil, errors.New("local proof result is unresolved")
		}
		view, err := classicLocalRecoveredView(intent, result)
		if err != nil {
			return nil, err
		}
		validated := acme.ClassicLocalValidationView(view)
		if acme.ValidateClassicSQLIssuedOrder(publicOrder,
			validated) != nil {
			return nil, errors.New("local certificate differs from order")
		}
		certificate, err := classicSQLCertificateFromResult(validated)
		if err != nil || db.verifyPublishedClassicSQLResult(order,
			validated, certificate, getter) != nil {
			return nil, errors.New("local published certificate differs")
		}
		registry, leaf, attribution, err = db.readClassicSQLCAReceipt(
			validated, getter)
		if err != nil {
			return nil, err
		}
		startRaw, err = db.readClassicLocalStart(order.ID)
		if err != nil {
			return nil, err
		}
		serial, resultRaw = result.Serial, raw
		issuerFingerprint = result.IssuerFingerprint
	case 2:
		intent, _, err := db.readClassicSQLIntent(order.ID)
		if err != nil {
			return nil, err
		}
		result, raw, err := db.readClassicSQLResult(order.ID)
		if err != nil || result.Version != classicSQLClaimResultVersion {
			return nil, errors.New("SQL proof result is unresolved")
		}
		view, err := classicSQLRecoveredView(intent, result)
		if err != nil {
			return nil, err
		}
		if acme.ValidateClassicSQLIssuedOrder(publicOrder, view) != nil {
			return nil, errors.New("SQL certificate differs from order")
		}
		certificate, err := classicSQLCertificateFromResult(view)
		if err != nil || db.verifyPublishedClassicSQLResult(order,
			view, certificate, getter) != nil {
			return nil, errors.New("SQL published certificate differs")
		}
		registry, leaf, attribution, err = db.readClassicSQLCAReceipt(
			view, getter)
		if err != nil {
			return nil, err
		}
		startRaw, err = db.readClassicSQLStart(order.ID)
		if err != nil {
			return nil, err
		}
		serial, resultRaw = result.Serial, raw
		issuerFingerprint = result.IssuerFingerprint
	case 3:
		intent, _, err := db.readClassicExternalIntent(order.ID)
		if err != nil {
			return nil, err
		}
		result, raw, err := db.readClassicExternalResult(order.ID)
		if err != nil {
			return nil, err
		}
		view := classicExternalRecoveredView(intent, result)
		if acme.ValidateClassicExternalIssuedOrder(publicOrder,
			view) != nil {
			return nil, errors.New("external certificate differs from order")
		}
		certificate, err := classicExternalCertificateFromResult(view)
		if err != nil || db.verifyPublishedClassicExternalResult(order,
			view, certificate, getter) != nil {
			return nil, errors.New("external published certificate differs")
		}
		registry, leaf, attribution, err = db.readClassicExternalCAReceipt(
			view, getter)
		if err != nil {
			return nil, err
		}
		startRaw, err = db.readClassicExternalStart(order.ID)
		if err != nil {
			return nil, err
		}
		var start classicExternalStartRecord
		digest := sha256.Sum256(raw)
		if json.Unmarshal(startRaw, &start) != nil ||
			!start.ResultBoundToClaim ||
			!start.ProfileValidated ||
			start.ApprovedDigest == [32]byte{} ||
			start.ResultDigest != hex.EncodeToString(digest[:]) {
			return nil, errors.New("external result is unresolved")
		}
		serial, resultRaw = result.Serial, raw
		issuerFingerprint = result.IssuerFingerprint
		operation, present, err := db.optionalOrderV3ProofRow(getter,
			classicFinalizationSerialTable,
			string(classicExternalOperationKey(intent.OperationID)),
			maxAccountOrderIDBytes)
		if err != nil || !present ||
			!bytes.Equal(operation.value, []byte(order.ID)) {
			return nil, errors.New("external operation reservation differs")
		}
		operationRow = &operation
	default:
		return nil, errors.New("classic proof version is unknown")
	}
	serialRow, present, err := db.optionalOrderV3ProofRow(getter,
		classicFinalizationSerialTable, serial, classicOwnerRecordLimit)
	if err != nil || !present {
		return nil, errors.New("classic proof serial reservation is absent")
	}
	var start struct {
		OrderID      string   `json:"orderId"`
		IntentDigest [32]byte `json:"intentDigest"`
	}
	if json.Unmarshal(startRaw, &start) != nil ||
		start.OrderID != order.ID ||
		start.IntentDigest != sha256.Sum256(intentRow.value) {
		return nil, errors.New("classic signing claim differs from intent")
	}
	var serialRecord classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRow.value, &serialRecord) != nil ||
		serialRecord.OrderID != order.ID ||
		serialRecord.Serial != serial ||
		serialRecord.IssuerFingerprint != issuerFingerprint ||
		(header.Version == 3 && serialRecord.Version != 3 ||
			header.Version != 3 && serialRecord.Version != 1) {
		return nil, errors.New("classic serial reservation differs")
	}
	rows := []orderV3ProofRow{
		intentRow,
		{table: classicFinalizationResultTable,
			key: []byte(order.ID), value: resultRaw},
		{table: classicFinalizationStartedTable,
			key: []byte(order.ID), value: startRaw},
		serialRow,
	}
	registryTable := classicSQLCARegistryTable
	if header.Version == 3 {
		registryTable = classicExternalCARegistryTable
	}
	rows = append(rows,
		orderV3ProofRow{table: registryTable, key: []byte(serial),
			value: registry, keep: true},
		orderV3ProofRow{table: classicSQLCALeafTable,
			key: []byte(serial), value: leaf, keep: true},
		orderV3ProofRow{table: classicSQLCADataTable,
			key: []byte(serial), value: attribution, keep: true},
	)
	certificateRaw, err := getter.GetBounded(certTable,
		[]byte(order.CertificateID), maxClassicSQLCertificateRecordBytes)
	if err != nil {
		return nil, err
	}
	serialIndexRaw, err := getter.GetBounded(certBySerialTable,
		[]byte(serial), classicOwnerRecordLimit)
	if err != nil {
		return nil, err
	}
	rows = append(rows,
		orderV3ProofRow{table: certTable,
			key:   []byte(order.CertificateID),
			value: certificateRaw, keep: true},
		orderV3ProofRow{table: certBySerialTable,
			key: []byte(serial), value: serialIndexRaw, keep: true},
	)
	if operationRow != nil {
		rows = append(rows, *operationRow)
	}
	return rows, nil
}

func (db *DB) verifyRetainedSLHProof(order *dbOrder,
	raw []byte, getter boundedPointGetter,
) error {
	result, stored, err := db.readSLHSignedResult(order.ID)
	if err != nil || !bytes.Equal(raw, stored) ||
		!result.ClaimAuthorized ||
		order.CertificateID == "" {
		return errors.New("SLH proof result is unresolved")
	}
	certificateRaw, err := getter.GetBounded(certTable,
		[]byte(order.CertificateID), maxClassicSQLCertificateRecordBytes)
	if err != nil {
		return err
	}
	certificate, err := decodeDBCertificate(order.CertificateID,
		certificateRaw)
	if err != nil || certificate == nil ||
		certificate.OrderID != order.ID ||
		certificate.AccountID != order.AccountID ||
		certificate.Leaf == nil ||
		certificate.Leaf.SerialNumber == nil ||
		certificate.Leaf.SerialNumber.String() != result.Serial {
		return errors.New("SLH published certificate differs")
	}
	chain, err := slhResultChain(certificate)
	if err != nil || len(chain) != len(result.ChainDER) {
		return errors.New("SLH published chain differs")
	}
	for index, der := range chain {
		if !bytes.Equal(der, result.ChainDER[index]) {
			return errors.New("SLH published DER differs")
		}
	}
	return nil
}
