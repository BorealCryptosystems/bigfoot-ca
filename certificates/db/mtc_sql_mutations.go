// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log"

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
	return db.commitMTCSQLMutation(controller, controller.state, after,
		revokedCertsTable, serial, nil, wire)
}

func (db *DB) storeMTCCRLWithSQLContinuity(ctx context.Context,
	controller *mtcSQLContinuity,
	info *CertificateRevocationListInfo, writer string,
	revocationSnapshot [sha256.Size]byte,
) error {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if !controller.ready || ctx == nil || ctx.Err() != nil ||
		info == nil || len(info.DER) == 0 ||
		!validCRLWriter(writer) || writer == classicCRLWriter {
		return errors.New("MTC SQL CRL is unavailable")
	}
	currentRevocations, err := db.mtcRevocationDigestContext(ctx,
		nil, nil)
	if err != nil {
		return err
	}
	if currentRevocations != controller.state.RevocationDigest {
		controller.ready = false
		return errors.New("MTC SQL revocations changed outside continuity")
	}
	if revocationSnapshot != currentRevocations {
		return ErrCRLConcurrentWrite
	}
	now, err := db.ServerNow(ctx)
	if err != nil || now.IsZero() || !info.ExpiresAt.After(now) {
		return errors.New("MTC SQL CRL is no longer fresh at publication")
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
	encoded, err := marshalMTCSQLCRL(info, writer)
	if err != nil {
		return err
	}
	after := controller.state
	after.Sequence++
	after.CRLNumber = info.Number
	after.CRLDigest = sha256.Sum256(info.DER)
	after.CRLRevocationDigest = revocationSnapshot
	if err := db.commitMTCSQLMutation(controller, controller.state, after,
		crlTable, crlKey, priorWire, encoded); err != nil {
		return err
	}
	if len(encoded) >= mtcStoredCRLWarningBytes {
		log.Printf("MTC SQL CRL storage nearing capacity: %d of %d bytes",
			len(encoded), maxMTCStoredCRLBytes)
	}
	return nil
}

// commitMTCSQLMutation runs with the controller mutex held. The business row
// and continuity row share one SQL transaction; readback resolves an uncertain
// response only when the exact complete tuple can be proven.
func (db *DB) commitMTCSQLMutation(controller *mtcSQLContinuity,
	before, after ledger.SQLContinuityState, objectTable, objectKey,
	beforeObject, afterObject []byte,
) error {
	beforeState, err := ledger.SQLContinuityWire(before)
	if err != nil {
		return err
	}
	afterState, err := ledger.SQLContinuityWire(after)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(controller.bucket, controller.key, beforeState)
	tx.Cmp(objectTable, objectKey, beforeObject)
	tx.Set(objectTable, objectKey, afterObject)
	tx.Set(controller.bucket, controller.key, afterState)
	updateErr := db.Update(tx)
	currentState, stateErr := db.GetBounded(controller.bucket,
		controller.key, maxMTCSQLContinuityRowBytes)
	var currentObject []byte
	var objectErr error
	switch {
	case bytes.Equal(objectTable, revokedCertsTable):
		currentObject, objectErr = db.GetBounded(objectTable, objectKey,
			maxMTCRevocationRecordBytes)
	case bytes.Equal(objectTable, crlTable):
		currentObject, objectErr = db.GetBounded(objectTable, objectKey,
			maxMTCStoredCRLBytes)
	default:
		controller.ready = false
		return errors.New("MTC SQL mutation table is invalid")
	}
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
		controller.state = after
		return nil
	}
	if updateErr != nil && bytes.Equal(currentState, beforeState) &&
		bytes.Equal(currentObject, beforeObject) {
		return updateErr
	}
	controller.ready = false
	return errors.Join(updateErr,
		errors.New("MTC SQL mutation result is uncertain"))
}
