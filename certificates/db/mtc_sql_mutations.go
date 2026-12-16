// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

func (db *DB) revokeMTCWithSQLContinuity(controller *mtcSQLContinuity,
	record *RevokedCertificateInfo, wire []byte,
) error {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if !controller.ready || record == nil || record.Serial == "" {
		return errors.New("MTC SQL revocation is unavailable")
	}
	beforeDigest, err := db.mtcRevocationDigest(nil, nil)
	if err != nil || beforeDigest != controller.state.RevocationDigest {
		controller.ready = false
		return errors.New("MTC SQL revocations changed outside continuity")
	}
	serial := []byte(record.Serial)
	afterDigest, err := db.mtcRevocationDigest(serial, wire)
	if err != nil {
		return err
	}
	after := controller.state
	after.Sequence++
	after.RevocationDigest = afterDigest
	intent := ledger.SQLMutationIntent{
		Kind: "revoke", ObjectID: record.Serial,
		PayloadDigest: sha256.Sum256(wire),
		Before:        controller.state, After: after,
	}
	return db.commitMTCSQLMutation(controller, intent,
		revokedCertsTable, serial, nil, wire)
}

func (db *DB) storeMTCCRLWithSQLContinuity(controller *mtcSQLContinuity,
	info *CertificateRevocationListInfo, writer string,
) error {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if !controller.ready || info == nil || len(info.DER) == 0 ||
		!validCRLWriter(writer) || writer == classicCRLWriter {
		return errors.New("MTC SQL CRL is unavailable")
	}
	prior, priorWire, err := db.readOwnedCRL()
	if err != nil && !database.IsErrNotFound(err) {
		controller.ready = false
		return err
	}
	if prior == nil {
		if controller.state.CRLNumber != -1 ||
			controller.state.CRLDigest != [32]byte{} || info.Number != 0 {
			controller.ready = false
			return errors.New("MTC SQL CRL previous state is missing")
		}
	} else if prior.Writer != writer ||
		prior.Number != controller.state.CRLNumber ||
		sha256.Sum256(prior.DER) != controller.state.CRLDigest ||
		info.Number != prior.Number+1 {
		controller.ready = false
		return ErrCRLOwnerConflict
	}
	encoded, err := json.Marshal(persistedCRL{
		CertificateRevocationListInfo: *info, Writer: writer,
	})
	if err != nil {
		return err
	}
	after := controller.state
	after.Sequence++
	after.CRLNumber = info.Number
	after.CRLDigest = sha256.Sum256(info.DER)
	intent := ledger.SQLMutationIntent{
		Kind: "crl", ObjectID: writer,
		PayloadDigest: sha256.Sum256(encoded),
		Before:        controller.state, After: after,
	}
	return db.commitMTCSQLMutation(controller, intent,
		crlTable, crlKey, priorWire, encoded)
}

// commitMTCSQLMutation runs with the controller mutex held. It never infers a
// rollback from a timeout: readback must prove either complete exact state.
func (db *DB) commitMTCSQLMutation(controller *mtcSQLContinuity,
	intent ledger.SQLMutationIntent, objectTable, objectKey,
	beforeObject, afterObject []byte,
) error {
	beforeState, err := ledger.SQLContinuityWire(intent.Before)
	if err != nil {
		return err
	}
	afterState, err := ledger.SQLContinuityWire(intent.After)
	if err != nil {
		return err
	}
	if err := controller.journal.BeginSQLMutation(intent); err != nil {
		controller.ready = false
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(controller.bucket, controller.key, beforeState)
	tx.Cmp(objectTable, objectKey, beforeObject)
	tx.Set(objectTable, objectKey, afterObject)
	tx.Set(controller.bucket, controller.key, afterState)
	updateErr := db.Update(tx)
	currentState, stateErr := db.Get(controller.bucket, controller.key)
	currentObject, objectErr := db.Get(objectTable, objectKey)
	if database.IsErrNotFound(objectErr) {
		currentObject, objectErr = nil, nil
	}
	if stateErr != nil || objectErr != nil {
		controller.ready = false
		return errors.Join(updateErr,
			errors.New("MTC SQL mutation result could not be read"))
	}
	if bytes.Equal(currentState, afterState) &&
		bytes.Equal(currentObject, afterObject) {
		if err := controller.journal.ConfirmSQLMutation(intent); err != nil {
			controller.ready = false
			return err
		}
		controller.state = intent.After
		return nil
	}
	if updateErr != nil && bytes.Equal(currentState, beforeState) &&
		bytes.Equal(currentObject, beforeObject) {
		if err := controller.journal.CancelSQLMutation(intent); err != nil {
			controller.ready = false
			return errors.Join(updateErr, err)
		}
		return updateErr
	}
	controller.ready = false
	return errors.Join(updateErr,
		errors.New("MTC SQL mutation result is uncertain"))
}
