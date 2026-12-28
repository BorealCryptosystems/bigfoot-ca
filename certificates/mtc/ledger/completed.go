// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"math"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// CompletedCertificate returns the first certificate durably completed for an
// issuance request. The exact DER is retained so retries cannot change its
// randomized cosignatures. The log origin, intent index, and certificate
// serial form its immutable identity; the issuer verifies their relationship.
func (j *Journal) CompletedCertificate(requestID [32]byte,
	maxBytes int,
) ([]byte, bool, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} || maxBytes <= 0 {
		return nil, false, ErrCorrupt
	}
	var der []byte
	err := j.readLimit(certificateRecordLimit(maxBytes), func(tx database.ReadTransaction) error {
		if tableErr := requireJournalTables(tx, intentsBucket, completedCertificateBucket, completedSerialBucket); tableErr != nil {
			return tableErr
		}
		if err := checkIssuanceIntent(tx, requestID); err != nil {
			return err
		}
		stored, err := journalBoundedRecord(tx, completedCertificateBucket, requestID[:], certificateRecordLimit(maxBytes))
		if err != nil {
			return err
		}
		if stored == nil {
			return nil
		}
		if len(stored) < 9 || len(stored)-8 > maxBytes {
			return ErrCorrupt
		}
		serial := binary.BigEndian.Uint64(stored[:8])
		key := indexKey(serial)
		serialRecord, serialRecordErr := journalRecord(tx, completedSerialBucket, key[:])
		if serialRecordErr != nil {
			return serialRecordErr
		}
		if !bytes.Equal(serialRecord,
			requestID[:]) {
			return ErrCorrupt
		}
		der = bytes.Clone(stored[8:])
		return nil
	})
	return der, der != nil, err
}

// SaveCompletedCertificate atomically retains the first verified DER for an
// issuance request. Concurrent completions receive that same stored DER.
// Callers must verify the returned certificate before exposing it.
func (j *Journal) SaveCompletedCertificate(requestID [32]byte,
	serial uint64, der []byte, maxBytes int,
) ([]byte, error) {
	if j != nil && j.checkpointFenced.Load() {
		return nil, ErrConflict
	}
	return j.saveCompletedCertificate(false, requestID, serial, der, maxBytes)
}

func (j *Journal) saveCompletedCertificate(fenced bool, requestID [32]byte,
	serial uint64, der []byte, maxBytes int,
) ([]byte, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} ||
		serial == 0 || len(der) == 0 || maxBytes <= 0 || len(der) > maxBytes || len(der) > math.MaxInt-8 {
		return nil, ErrLimit
	}
	var stored []byte
	err := j.writeLimit(certificateRecordLimit(maxBytes), func(tx database.WriteTransaction) error {
		if err := requireCheckpointMode(tx, fenced); err != nil {
			return err
		}
		if tableErr := requireJournalTables(tx, intentsBucket, completedCertificateBucket, completedSerialBucket); tableErr != nil {
			return tableErr
		}
		if err := checkIssuanceIntent(tx, requestID); err != nil {
			return err
		}
		intent, intentErr := journalRecord(tx, intentsBucket, requestID[:])
		if intentErr != nil {
			return intentErr
		}
		if serial&((uint64(1)<<48)-1) != binary.BigEndian.Uint64(intent[:8]) {
			return ErrConflict
		}
		serialKey := indexKey(serial)
		serials := completedSerialBucket
		serialRecord, serialRecordErr := journalRecord(tx, serials, serialKey[:])
		if serialRecordErr != nil {
			return serialRecordErr
		}
		if existing := serialRecord; existing != nil &&
			!bytes.Equal(existing, requestID[:]) {
			return ErrConflict
		}
		bucket := completedCertificateBucket
		prior, err := journalBoundedRecord(tx, bucket, requestID[:], certificateRecordLimit(maxBytes))
		if err != nil {
			return err
		}
		if prior != nil {
			serialRecord, serialRecordErr := journalRecord(tx, serials, serialKey[:])
			if serialRecordErr != nil {
				return serialRecordErr
			}
			if len(prior) < 9 || len(prior)-8 > maxBytes ||
				binary.BigEndian.Uint64(prior[:8]) != serial ||
				!bytes.Equal(serialRecord, requestID[:]) {
				return ErrCorrupt
			}
			stored = bytes.Clone(prior[8:])
			return nil
		}
		value := make([]byte, 8+len(der))
		binary.BigEndian.PutUint64(value[:8], serial)
		copy(value[8:], der)
		if err := tx.Set(bucket, requestID[:], value); err != nil {
			return err
		}
		if err := tx.Set(serials, serialKey[:], requestID[:]); err != nil {
			return err
		}
		stored = bytes.Clone(der)
		return nil
	})
	return stored, err
}

// ContainsCompletedSerial identifies a certificate durably completed by this
// log. It selects this CA's individual revocations from the authority DB.
func (j *Journal) ContainsCompletedSerial(serial uint64) (bool, error) {
	return j.completedSerialMatches(serial, nil)
}

// MatchesCompletedCertificate binds a revocation to the exact DER retained by
// this log. A serial alone cannot identify the issuer when logs coexist.
func (j *Journal) MatchesCompletedCertificate(serial uint64,
	der []byte,
) (bool, error) {
	if len(der) == 0 {
		return false, ErrCorrupt
	}
	return j.completedSerialMatches(serial, der)
}

func (j *Journal) completedSerialMatches(serial uint64,
	der []byte,
) (bool, error) {
	if j == nil || j.db == nil || serial == 0 {
		return false, ErrCorrupt
	}
	var found bool
	err := j.readLimit(certificateRecordLimit(len(der)), func(tx database.ReadTransaction) error {
		if tableErr := requireJournalTables(tx, completedSerialBucket, completedCertificateBucket); tableErr != nil {
			return tableErr
		}
		if tableErr := requireJournalTables(tx, intentsBucket, issuancePayloadBucket); tableErr != nil {
			return tableErr
		}
		key := indexKey(serial)
		id, idErr := journalRecord(tx, completedSerialBucket, key[:])
		if idErr != nil {
			return idErr
		}
		if id == nil {
			return nil
		}
		if len(id) != 32 {
			return ErrCorrupt
		}
		var requestID [32]byte
		copy(requestID[:], id)
		if err := checkIssuanceIntent(tx, requestID); err != nil {
			return err
		}
		intent, intentErr := journalRecord(tx, intentsBucket, id)
		if intentErr != nil {
			return intentErr
		}
		if serial&((uint64(1)<<48)-1) !=
			binary.BigEndian.Uint64(intent[:8]) {
			return ErrCorrupt
		}
		header, size, err := journalPrefix(tx, completedCertificateBucket, id, 8)
		if err != nil {
			return err
		}
		if size < 9 || len(header) != 8 || binary.BigEndian.Uint64(header) != serial {
			return ErrCorrupt
		}
		if der != nil {
			if int64(len(der)) != size-8 {
				return nil
			}
			stored, err := journalBoundedRecord(tx, completedCertificateBucket, id, certificateRecordLimit(len(der)))
			if err != nil {
				return err
			}
			if !bytes.Equal(stored[8:], der) {
				return nil
			}
		}
		found = true
		return nil
	})
	return found, err
}

func checkIssuanceIntent(tx database.ReadTransaction, requestID [32]byte) error {
	intent, intentErr := journalRecord(tx, intentsBucket, requestID[:])
	if intentErr != nil {
		return intentErr
	}
	_, payloadSize, err := journalPrefix(tx, issuancePayloadBucket, requestID[:], 0)
	if err != nil {
		return err
	}
	if len(intent) != 8+32 || payloadSize == 0 {
		return ErrCorrupt
	}
	index := binary.BigEndian.Uint64(intent[:8])
	key := indexKey(index)
	entry, entryErr := journalRecord(tx, entriesBucket, key[:])
	if entryErr != nil {
		return entryErr
	}
	if entry == nil {
		return ErrCorrupt
	}
	hash := merkle.LeafHash(entry)
	if !bytes.Equal(hash[:], intent[8:]) {
		return ErrCorrupt
	}
	return nil
}
