// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"sort"
	"strconv"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

type mtcSQLContinuity struct {
	mu      sync.Mutex
	journal *ledger.Journal
	bucket  []byte
	key     []byte
	state   ledger.SQLContinuityState
	ready   bool
}

// EnableSQLMTCContinuity checks the independent journal, the SQL owner,
// revocations and CRL before a MTC service may accept traffic. It never
// creates a missing SQL row or silently resolves an uncertain mutation.
func (db *DB) EnableSQLMTCContinuity(journal *ledger.Journal,
	bucket, key []byte,
) error {
	if db == nil || !db.SQLSchemaValidationOnly() || journal == nil ||
		len(bucket) == 0 || len(key) == 0 ||
		db.mtcSQLContinuity.Load() != nil {
		return errors.New("MTC SQL continuity configuration is invalid")
	}
	if err := db.AuthorityFenceHealth(); err != nil {
		return err
	}
	state, pending, err := journal.SQLContinuity()
	if err != nil {
		return err
	}
	stored, err := db.Get(bucket, key)
	if err != nil {
		return errors.New("MTC SQL continuity row is unavailable")
	}
	if pending != nil {
		state, err = db.reconcileMTCSQLIntent(journal, *pending, stored)
		if err != nil {
			return err
		}
	}
	expected, err := ledger.SQLContinuityWire(state)
	if err != nil || !bytes.Equal(stored, expected) {
		return errors.New("MTC SQL state differs from independent journal")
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
		return errors.New("MTC SQL revocations differ from journal continuity")
	}
	storedCRL, _, err := db.readOwnedCRL()
	journalState, journalErr := journal.State()
	if journalErr != nil {
		return journalErr
	}
	if database.IsErrNotFound(err) {
		if state.CRLNumber != -1 || state.CRLDigest != [32]byte{} {
			return errors.New("MTC SQL CRL is missing from continuity state")
		}
	} else if err != nil || storedCRL == nil ||
		storedCRL.Number != state.CRLNumber ||
		sha256.Sum256(storedCRL.DER) != state.CRLDigest ||
		storedCRL.Writer != mtcCRLWriterPrefix+journalState.Origin {
		return errors.New("MTC SQL CRL differs from journal continuity")
	}
	controller := &mtcSQLContinuity{
		journal: journal, bucket: bytes.Clone(bucket), key: bytes.Clone(key),
		state: state, ready: true,
	}
	if !db.mtcSQLContinuity.CompareAndSwap(nil, controller) {
		return errors.New("MTC SQL continuity was already enabled")
	}
	return nil
}

func (db *DB) reconcileMTCSQLIntent(journal *ledger.Journal,
	intent ledger.SQLMutationIntent, stored []byte,
) (ledger.SQLContinuityState, error) {
	before, err := ledger.SQLContinuityWire(intent.Before)
	if err != nil {
		return ledger.SQLContinuityState{}, err
	}
	after, err := ledger.SQLContinuityWire(intent.After)
	if err != nil {
		return ledger.SQLContinuityState{}, err
	}
	if intent.Kind != "revoke" && intent.Kind != "crl" {
		return ledger.SQLContinuityState{},
			errors.New("MTC SQL mutation requires owner reconciliation")
	}
	var current []byte
	if intent.Kind == "revoke" {
		current, err = db.Get(revokedCertsTable, []byte(intent.ObjectID))
	} else {
		current, err = db.Get(crlTable, crlKey)
	}
	if database.IsErrNotFound(err) {
		current, err = nil, nil
	}
	if err != nil {
		return ledger.SQLContinuityState{}, err
	}
	switch {
	case bytes.Equal(stored, after) && current != nil &&
		sha256.Sum256(current) == intent.PayloadDigest:
		if err := journal.ConfirmSQLMutation(intent); err != nil {
			return ledger.SQLContinuityState{}, err
		}
		return intent.After, nil
	case bytes.Equal(stored, before) &&
		db.mtcIntentBeforeObjectMatches(intent, current):
		if err := journal.CancelSQLMutation(intent); err != nil {
			return ledger.SQLContinuityState{}, err
		}
		return intent.Before, nil
	default:
		return ledger.SQLContinuityState{},
			errors.New("MTC SQL mutation and business record disagree")
	}
}

// ReconcileSQLMTCMutation resolves a non-owner intention before a new SQL
// owner generation is claimed. The caller holds the exclusive SQL lease.
// Full revocation and CRL state is verified again by EnableSQLMTCContinuity.
func (db *DB) ReconcileSQLMTCMutation(journal *ledger.Journal,
	intent ledger.SQLMutationIntent, stored []byte,
) (ledger.SQLContinuityState, error) {
	if db == nil || journal == nil || !db.SQLSchemaValidationOnly() ||
		(intent.Kind != "revoke" && intent.Kind != "crl") {
		return ledger.SQLContinuityState{},
			errors.New("MTC SQL intention cannot be reconciled")
	}
	return db.reconcileMTCSQLIntent(journal, intent, stored)
}

func (db *DB) mtcIntentBeforeObjectMatches(
	intent ledger.SQLMutationIntent, current []byte,
) bool {
	if intent.Kind == "revoke" {
		return current == nil
	}
	if intent.Kind != "crl" {
		return false
	}
	if intent.Before.CRLNumber == -1 {
		return current == nil
	}
	var prior persistedCRL
	return json.Unmarshal(current, &prior) == nil &&
		prior.Number == intent.Before.CRLNumber &&
		sha256.Sum256(prior.DER) == intent.Before.CRLDigest &&
		prior.Writer == intent.ObjectID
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
	current, err := db.Get(controller.bucket, controller.key)
	if err != nil || !bytes.Equal(current, expected) {
		controller.ready = false
		return errors.New("MTC SQL continuity changed during service")
	}
	return nil
}

func (db *DB) mtcRevocationDigest(addKey, addValue []byte) ([32]byte, error) {
	entries, err := db.List(revokedCertsTable)
	if err != nil {
		return [32]byte{}, err
	}
	values := make(map[string][]byte, len(entries)+1)
	for _, entry := range entries {
		if entry == nil || len(entry.Key) == 0 || len(entry.Value) == 0 {
			return [32]byte{}, errors.New("MTC revocation row is invalid")
		}
		key := string(entry.Key)
		if _, exists := values[key]; exists {
			return [32]byte{}, errors.New("MTC revocation serial is duplicated")
		}
		if err := validateMTCRevocationRow(entry.Key, entry.Value); err != nil {
			return [32]byte{}, err
		}
		values[key] = entry.Value
	}
	if addKey != nil {
		if _, exists := values[string(addKey)]; exists {
			return [32]byte{}, ErrAlreadyExists
		}
		if err := validateMTCRevocationRow(addKey, addValue); err != nil {
			return [32]byte{}, err
		}
		values[string(addKey)] = addValue
	}
	if len(values) == 0 {
		return [32]byte{}, nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	hasher := sha256.New()
	for _, key := range keys {
		if err := writeMTCContinuityPart(hasher, []byte(key)); err != nil {
			return [32]byte{}, err
		}
		if err := writeMTCContinuityPart(hasher, values[key]); err != nil {
			return [32]byte{}, err
		}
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
