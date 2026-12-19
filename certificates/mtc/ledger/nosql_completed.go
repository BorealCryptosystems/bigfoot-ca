// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"
)

func noSQLCompletedKey(requestID [32]byte) []byte {
	return noSQLKey('c', requestID[:])
}

func noSQLCompletedDERKey(requestID [32]byte) []byte {
	return noSQLKey('d', requestID[:])
}

func noSQLCompletedSerialKey(serial uint64) []byte {
	return noSQLIndexKey('s', serial)
}

// CompletedCertificate returns the first exact DER persisted for a request.
// The serial, request and immutable append must agree before it is returned.
func (j *NoSQLJournal) CompletedCertificate(requestID [32]byte,
	maxBytes int,
) ([]byte, bool, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} ||
		maxBytes <= 0 || maxBytes > database.MaxBoundedGetValueBytes {
		return nil, false, ErrCorrupt
	}
	serialWire, found, err := j.readValue(noSQLCompletedKey(requestID), 8)
	if err != nil || !found {
		return nil, false, err
	}
	if len(serialWire) != 8 {
		return nil, false, ErrCorrupt
	}
	serial := binary.BigEndian.Uint64(serialWire)
	if serial == 0 {
		return nil, false, ErrCorrupt
	}
	index, _, _, submitted, err := j.LookupIssuance(requestID,
		j.maxEntryBytes, j.maxPayloadBytes)
	if err != nil || !submitted || serial&((uint64(1)<<48)-1) != index {
		return nil, false, errors.Join(err, ErrCorrupt)
	}
	der, hasDER, err := j.readValue(noSQLCompletedDERKey(requestID),
		maxBytes)
	if err != nil || !hasDER || len(der) == 0 {
		return nil, false, errors.Join(err, ErrCorrupt)
	}
	boundID, hasSerial, err := j.readValue(noSQLCompletedSerialKey(serial), 32)
	if err != nil || !hasSerial || !bytes.Equal(boundID, requestID[:]) {
		return nil, false, errors.Join(err, ErrCorrupt)
	}
	return der, true, nil
}

// SaveCompletedCertificate persists one exact local completion. The fenced
// SQL path requires a one-shot completion claim instead.
func (j *NoSQLJournal) SaveCompletedCertificate(requestID [32]byte,
	serial uint64, der []byte, maxBytes int,
) ([]byte, error) {
	if j == nil || j.fenced {
		return nil, ErrConflict
	}
	return j.saveNoSQLCompleted(requestID, serial, der, maxBytes)
}

func (j *NoSQLJournal) saveNoSQLCompleted(requestID [32]byte,
	serial uint64, der []byte, maxBytes int,
) ([]byte, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} ||
		serial == 0 || len(der) == 0 || maxBytes <= 0 ||
		maxBytes > database.MaxBoundedGetValueBytes || len(der) > maxBytes {
		return nil, ErrLimit
	}
	index, _, _, found, err := j.LookupIssuance(requestID,
		j.maxEntryBytes, j.maxPayloadBytes)
	if err != nil || !found || serial&((uint64(1)<<48)-1) != index {
		return nil, errors.Join(err, ErrConflict)
	}
	prior, exists, err := j.CompletedCertificate(requestID, maxBytes)
	if err != nil {
		return nil, err
	}
	if exists {
		serialWire, hasSerial, err := j.readValue(
			noSQLCompletedKey(requestID), 8)
		if err != nil || !hasSerial || len(serialWire) != 8 ||
			binary.BigEndian.Uint64(serialWire) != serial ||
			!bytes.Equal(prior, der) {
			return nil, errors.Join(err, ErrConflict)
		}
		return prior, nil
	}
	serialKey := noSQLCompletedSerialKey(serial)
	boundID, occupied, err := j.readValue(serialKey, 32)
	if err != nil {
		return nil, err
	}
	if occupied {
		if !bytes.Equal(boundID, requestID[:]) {
			return nil, ErrConflict
		}
		return nil, ErrCorrupt
	}
	var serialWire [8]byte
	binary.BigEndian.PutUint64(serialWire[:], serial)
	tx := new(database.Tx)
	tx.Cmp(noSQLJournalTable, noSQLCompletedKey(requestID), nil)
	tx.Cmp(noSQLJournalTable, noSQLCompletedDERKey(requestID), nil)
	tx.Cmp(noSQLJournalTable, serialKey, nil)
	tx.Set(noSQLJournalTable, noSQLCompletedKey(requestID), serialWire[:])
	tx.Set(noSQLJournalTable, noSQLCompletedDERKey(requestID), bytes.Clone(der))
	tx.Set(noSQLJournalTable, serialKey, requestID[:])
	if err := j.db.Update(tx); err != nil {
		prior, exists, readErr := j.CompletedCertificate(requestID, maxBytes)
		if readErr == nil && exists {
			storedSerial, _, serialErr := j.readValue(
				noSQLCompletedKey(requestID), 8)
			if serialErr == nil && len(storedSerial) == 8 &&
				binary.BigEndian.Uint64(storedSerial) == serial &&
				bytes.Equal(prior, der) {
				return prior, nil
			}
			return nil, errors.Join(serialErr, ErrConflict)
		}
		if readErr == nil && errors.Is(err, database.ErrCompareFailed) {
			return nil, ErrConflict
		}
		return nil, errors.Join(ErrUncertain, err, readErr)
	}
	return bytes.Clone(der), nil
}

// ContainsCompletedSerial identifies a certificate completed by this log.
func (j *NoSQLJournal) ContainsCompletedSerial(serial uint64) (bool, error) {
	return j.noSQLCompletedSerialMatches(serial, nil)
}

// MatchesCompletedCertificate also checks the exact DER, not only its serial.
func (j *NoSQLJournal) MatchesCompletedCertificate(serial uint64,
	der []byte,
) (bool, error) {
	if len(der) == 0 {
		return false, ErrCorrupt
	}
	return j.noSQLCompletedSerialMatches(serial, der)
}

func (j *NoSQLJournal) noSQLCompletedSerialMatches(serial uint64,
	der []byte,
) (bool, error) {
	if j == nil || j.db == nil || serial == 0 {
		return false, ErrCorrupt
	}
	id, found, err := j.readValue(noSQLCompletedSerialKey(serial), 32)
	if err != nil || !found {
		return false, err
	}
	if len(id) != 32 {
		return false, ErrCorrupt
	}
	var requestID [32]byte
	copy(requestID[:], id)
	stored, complete, err := j.CompletedCertificate(requestID,
		database.MaxBoundedGetValueBytes)
	if err != nil || !complete {
		return false, errors.Join(err, ErrCorrupt)
	}
	serialWire, hasSerial, err := j.readValue(noSQLCompletedKey(requestID), 8)
	if err != nil || !hasSerial || len(serialWire) != 8 ||
		binary.BigEndian.Uint64(serialWire) != serial {
		return false, errors.Join(err, ErrCorrupt)
	}
	if der != nil && !bytes.Equal(stored, der) {
		return false, nil
	}
	return true, nil
}
