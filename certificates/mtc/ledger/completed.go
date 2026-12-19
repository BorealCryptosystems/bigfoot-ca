// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"

	"go.etcd.io/bbolt"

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
	err := j.db.View(func(tx *bbolt.Tx) error {
		if tx.Bucket(intentsBucket) == nil ||
			tx.Bucket(completedCertificateBucket) == nil ||
			tx.Bucket(completedSerialBucket) == nil {
			return ErrCorrupt
		}
		if err := checkIssuanceIntent(tx, requestID); err != nil {
			return err
		}
		stored := tx.Bucket(completedCertificateBucket).Get(requestID[:])
		if stored == nil {
			return nil
		}
		if len(stored) < 9 || len(stored)-8 > maxBytes {
			return ErrCorrupt
		}
		serial := binary.BigEndian.Uint64(stored[:8])
		key := indexKey(serial)
		if !bytes.Equal(tx.Bucket(completedSerialBucket).Get(key[:]),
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
		serial == 0 || len(der) == 0 || maxBytes <= 0 || len(der) > maxBytes {
		return nil, ErrLimit
	}
	var stored []byte
	err := j.db.Update(func(tx *bbolt.Tx) error {
		if err := requireCheckpointMode(tx, fenced); err != nil {
			return err
		}
		if tx.Bucket(intentsBucket) == nil ||
			tx.Bucket(completedCertificateBucket) == nil ||
			tx.Bucket(completedSerialBucket) == nil {
			return ErrCorrupt
		}
		if err := checkIssuanceIntent(tx, requestID); err != nil {
			return err
		}
		intent := tx.Bucket(intentsBucket).Get(requestID[:])
		if serial&((uint64(1)<<48)-1) != binary.BigEndian.Uint64(intent[:8]) {
			return ErrConflict
		}
		serialKey := indexKey(serial)
		serials := tx.Bucket(completedSerialBucket)
		if existing := serials.Get(serialKey[:]); existing != nil &&
			!bytes.Equal(existing, requestID[:]) {
			return ErrConflict
		}
		bucket := tx.Bucket(completedCertificateBucket)
		prior := bucket.Get(requestID[:])
		if prior != nil {
			if len(prior) < 9 || len(prior)-8 > maxBytes ||
				binary.BigEndian.Uint64(prior[:8]) != serial ||
				!bytes.Equal(serials.Get(serialKey[:]), requestID[:]) {
				return ErrCorrupt
			}
			stored = bytes.Clone(prior[8:])
			return nil
		}
		value := make([]byte, 8+len(der))
		binary.BigEndian.PutUint64(value[:8], serial)
		copy(value[8:], der)
		if err := bucket.Put(requestID[:], value); err != nil {
			return err
		}
		if err := serials.Put(serialKey[:], requestID[:]); err != nil {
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
	err := j.db.View(func(tx *bbolt.Tx) error {
		if tx.Bucket(completedSerialBucket) == nil ||
			tx.Bucket(completedCertificateBucket) == nil ||
			tx.Bucket(intentsBucket) == nil ||
			tx.Bucket(issuancePayloadBucket) == nil {
			return ErrCorrupt
		}
		key := indexKey(serial)
		id := tx.Bucket(completedSerialBucket).Get(key[:])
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
		intent := tx.Bucket(intentsBucket).Get(id)
		if serial&((uint64(1)<<48)-1) !=
			binary.BigEndian.Uint64(intent[:8]) {
			return ErrCorrupt
		}
		stored := tx.Bucket(completedCertificateBucket).Get(id)
		if len(stored) < 9 || binary.BigEndian.Uint64(stored[:8]) != serial {
			return ErrCorrupt
		}
		if der != nil && !bytes.Equal(stored[8:], der) {
			return nil
		}
		found = true
		return nil
	})
	return found, err
}

func checkIssuanceIntent(tx *bbolt.Tx, requestID [32]byte) error {
	intent := tx.Bucket(intentsBucket).Get(requestID[:])
	if len(intent) != 8+32 ||
		len(tx.Bucket(issuancePayloadBucket).Get(requestID[:])) == 0 {
		return ErrCorrupt
	}
	index := binary.BigEndian.Uint64(intent[:8])
	key := indexKey(index)
	entry := tx.Bucket(entriesBucket).Get(key[:])
	if entry == nil {
		return ErrCorrupt
	}
	hash := merkle.LeafHash(entry)
	if !bytes.Equal(hash[:], intent[8:]) {
		return ErrCorrupt
	}
	return nil
}
