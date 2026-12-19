// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

type mtcSQLContinuity struct {
	mu     sync.Mutex
	origin string
	bucket []byte
	key    []byte
	state  ledger.SQLContinuityState
	ready  bool
}

const maxMTCSQLContinuityRowBytes = 4096

// EnableSQLMTCContinuity checks the SQL owner, revocations and CRL before
// admitting MTC traffic. No local file participates in this decision.
func (db *DB) EnableSQLMTCContinuity(origin string, bucket, key []byte,
) error {
	if db == nil || !db.SQLSchemaValidationOnly() || origin == "" ||
		len(bucket) == 0 || len(key) == 0 ||
		db.mtcSQLContinuity.Load() != nil {
		return errors.New("MTC SQL continuity configuration is invalid")
	}
	if err := db.AuthorityFenceHealth(); err != nil {
		return err
	}
	stored, err := db.GetBounded(bucket, key,
		maxMTCSQLContinuityRowBytes)
	if err != nil {
		return errors.New("MTC SQL continuity row is unavailable")
	}
	var state ledger.SQLContinuityState
	if json.Unmarshal(stored, &state) != nil {
		return errors.New("MTC SQL continuity row is invalid")
	}
	expected, err := ledger.SQLContinuityWire(state)
	if err != nil || !bytes.Equal(stored, expected) {
		return errors.New("MTC SQL continuity row is not canonical")
	}
	fence := db.authorityFence.Load()
	var owner struct {
		Generation uint64 `json:"generation"`
	}
	if fence == nil || json.Unmarshal(fence.expected, &owner) != nil ||
		owner.Generation == 0 || owner.Generation != state.OwnerGeneration {
		return errors.New("MTC SQL owner differs from continuity state")
	}
	revocations, err := db.mtcRevocationDigest(nil, nil)
	if err != nil || revocations != state.RevocationDigest {
		return errors.New("MTC SQL revocations differ from continuity state")
	}
	storedCRL, _, err := db.readOwnedCRL()
	if database.IsErrNotFound(err) {
		if state.CRLNumber != -1 || state.CRLDigest != [32]byte{} ||
			state.CRLRevocationDigest != [32]byte{} {
			return errors.New("MTC SQL CRL is missing from continuity state")
		}
	} else if err != nil || storedCRL == nil ||
		storedCRL.Number != state.CRLNumber ||
		sha256.Sum256(storedCRL.DER) != state.CRLDigest ||
		storedCRL.Writer != mtcCRLWriterPrefix+origin {
		return errors.New("MTC SQL CRL differs from continuity state")
	}
	controller := &mtcSQLContinuity{
		origin: origin, bucket: bytes.Clone(bucket), key: bytes.Clone(key),
		state: state, ready: true,
	}
	if !db.mtcSQLContinuity.CompareAndSwap(nil, controller) {
		return errors.New("MTC SQL continuity was already enabled")
	}
	return nil
}

// MTCSQLContinuityHealth is checked before issuing or publishing. Any
// uncertain transition closes admission until exact reconciliation.
func (db *DB) MTCSQLContinuityHealth() error {
	if db == nil || db.AuthorityFenceHealth() != nil {
		return errors.New("MTC SQL owner is unavailable")
	}
	controller := db.mtcSQLContinuity.Load()
	if controller == nil {
		return errors.New("MTC SQL continuity is unavailable")
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if !controller.ready {
		return errors.New("MTC SQL continuity needs reconciliation")
	}
	expected, err := ledger.SQLContinuityWire(controller.state)
	if err != nil {
		controller.ready = false
		return err
	}
	current, err := db.GetBounded(controller.bucket, controller.key,
		maxMTCSQLContinuityRowBytes)
	if err != nil || !bytes.Equal(current, expected) {
		controller.ready = false
		return errors.New("MTC SQL continuity changed during service")
	}
	return nil
}

func (db *DB) mtcRevocationDigest(addKey, addValue []byte) ([32]byte, error) {
	return db.mtcRevocationDigestContext(context.Background(),
		addKey, addValue)
}

func (db *DB) mtcRevocationDigestContext(ctx context.Context,
	addKey, addValue []byte,
) ([32]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return [32]byte{}, errors.New("MTC revocation digest context is unavailable")
	}
	if addKey != nil {
		if len(addValue) == 0 || len(addValue) > maxMTCRevocationRecordBytes {
			return [32]byte{}, errors.New("MTC revocation record exceeds stored size limit")
		}
		if err := validateMTCRevocationRow(addKey, addValue); err != nil {
			return [32]byte{}, err
		}
	}
	hasher := sha256.New()
	write := func(key, value []byte) error {
		if err := writeMTCContinuityPart(hasher, key); err != nil {
			return err
		}
		return writeMTCContinuityPart(hasher, value)
	}
	inserted := false
	hasEntries := false
	err := db.forEachMTCRevocation(ctx,
		func(key, wire []byte) error {
			if addKey != nil && !inserted {
				switch bytes.Compare(addKey, key) {
				case 0:
					return ErrAlreadyExists
				case -1:
					if err := write(addKey, addValue); err != nil {
						return err
					}
					inserted = true
				}
			}
			if err := write(key, wire); err != nil {
				return err
			}
			hasEntries = true
			return nil
		})
	if err != nil {
		return [32]byte{}, err
	}
	if addKey != nil && !inserted {
		if err := write(addKey, addValue); err != nil {
			return [32]byte{}, err
		}
		hasEntries = true
	}
	if !hasEntries {
		return [32]byte{}, nil
	}
	var digest [32]byte
	copy(digest[:], hasher.Sum(nil))
	return digest, nil
}

func writeMTCContinuityPart(hasher hash.Hash, value []byte) error {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	if _, err := hasher.Write(length[:]); err != nil {
		return err
	}
	_, err := hasher.Write(value)
	return err
}

func validateMTCRevocationRow(key, wire []byte) error {
	serial, err := strconv.ParseUint(string(key), 10, 64)
	if err != nil || serial == 0 || strconv.FormatUint(serial, 10) != string(key) {
		return errors.New("MTC revocation serial is invalid")
	}
	var record RevokedCertificateInfo
	if json.Unmarshal(wire, &record) != nil || record.Serial != string(key) {
		return fmt.Errorf("MTC revocation %s differs from its key", key)
	}
	return nil
}
