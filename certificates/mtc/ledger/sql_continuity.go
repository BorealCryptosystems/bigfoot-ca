// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/json"
	"math"

	"go.etcd.io/bbolt"
)

var sqlConfirmedKey = []byte("confirmed")
var sqlPendingKey = []byte("pending")

// SQLContinuityState is a non-public journal checkpoint for the independent
// SQL authority state. The SQL copy is changed in the same transaction as the
// corresponding business record. CRLNumber -1 means no CRL has been written.
type SQLContinuityState struct {
	Version          int      `json:"version"`
	Sequence         uint64   `json:"sequence"`
	OwnerGeneration  uint64   `json:"ownerGeneration"`
	RevocationDigest [32]byte `json:"revocationDigest"`
	CRLNumber        int64    `json:"crlNumber"`
	CRLDigest        [32]byte `json:"crlDigest"`
}

// SQLMutationIntent is durable before a critical SQL transaction begins.
// Only an exact SQL result can confirm it after an uncertain COMMIT.
type SQLMutationIntent struct {
	Kind          string             `json:"kind"`
	ObjectID      string             `json:"objectId"`
	PayloadDigest [32]byte           `json:"payloadDigest"`
	Before        SQLContinuityState `json:"before"`
	After         SQLContinuityState `json:"after"`
}

func initialSQLContinuity() SQLContinuityState {
	return SQLContinuityState{Version: 1, CRLNumber: -1}
}

// InitialSQLContinuity is the value written by offline initialization of a
// new SQL MTC authority before either store has an operational mutation.
func InitialSQLContinuity() SQLContinuityState {
	return initialSQLContinuity()
}

func validSQLContinuity(state SQLContinuityState) bool {
	return state.Version == 1 && state.CRLNumber >= -1 &&
		state.Sequence < math.MaxUint64 && state.OwnerGeneration < math.MaxUint64 &&
		(state.CRLNumber != -1 || state.CRLDigest == [32]byte{})
}

func validSQLIntent(intent SQLMutationIntent) bool {
	if !validSQLContinuity(intent.Before) ||
		!validSQLContinuity(intent.After) ||
		intent.Before.Sequence == math.MaxUint64-1 ||
		intent.After.Sequence != intent.Before.Sequence+1 ||
		len(intent.ObjectID) == 0 || len(intent.ObjectID) > 256 ||
		intent.PayloadDigest == [32]byte{} {
		return false
	}
	switch intent.Kind {
	case "owner":
		return intent.After.OwnerGeneration == intent.Before.OwnerGeneration+1 &&
			intent.After.RevocationDigest == intent.Before.RevocationDigest &&
			intent.After.CRLNumber == intent.Before.CRLNumber &&
			intent.After.CRLDigest == intent.Before.CRLDigest
	case "revoke":
		return intent.After.OwnerGeneration == intent.Before.OwnerGeneration &&
			intent.After.RevocationDigest != intent.Before.RevocationDigest &&
			intent.After.CRLNumber == intent.Before.CRLNumber &&
			intent.After.CRLDigest == intent.Before.CRLDigest
	case "crl":
		return intent.After.OwnerGeneration == intent.Before.OwnerGeneration &&
			intent.After.RevocationDigest == intent.Before.RevocationDigest &&
			intent.After.CRLNumber == intent.Before.CRLNumber+1 &&
			intent.After.CRLDigest != [32]byte{}
	default:
		return false
	}
}

func readSQLContinuity(bucket *bbolt.Bucket) (
	SQLContinuityState, *SQLMutationIntent, error,
) {
	if bucket == nil {
		return SQLContinuityState{}, nil, ErrCorrupt
	}
	confirmed := initialSQLContinuity()
	if wire := bucket.Get(sqlConfirmedKey); wire != nil {
		if json.Unmarshal(wire, &confirmed) != nil ||
			!validSQLContinuity(confirmed) {
			return SQLContinuityState{}, nil, ErrCorrupt
		}
		canonical, err := json.Marshal(confirmed)
		if err != nil || !bytes.Equal(wire, canonical) {
			return SQLContinuityState{}, nil, ErrCorrupt
		}
	}
	var pending *SQLMutationIntent
	if wire := bucket.Get(sqlPendingKey); wire != nil {
		pending = new(SQLMutationIntent)
		if json.Unmarshal(wire, pending) != nil ||
			!validSQLIntent(*pending) || pending.Before != confirmed {
			return SQLContinuityState{}, nil, ErrCorrupt
		}
		canonical, err := json.Marshal(pending)
		if err != nil || !bytes.Equal(wire, canonical) {
			return SQLContinuityState{}, nil, ErrCorrupt
		}
	}
	return confirmed, pending, nil
}

// SQLContinuity returns the last confirmed state and any unresolved intent.
// The caller compares these values with SQL before accepting MTC traffic.
func (j *Journal) SQLContinuity() (
	SQLContinuityState, *SQLMutationIntent, error,
) {
	if j == nil || j.db == nil {
		return SQLContinuityState{}, nil, ErrCorrupt
	}
	var confirmed SQLContinuityState
	var pending *SQLMutationIntent
	err := j.db.View(func(tx *bbolt.Tx) error {
		var readErr error
		confirmed, pending, readErr = readSQLContinuity(
			tx.Bucket(sqlContinuityBucket))
		return readErr
	})
	return confirmed, pending, err
}

// BeginSQLMutation syncs the intent before the SQL mutation. A pending
// intent prevents another transition until exact recovery is complete.
func (j *Journal) BeginSQLMutation(intent SQLMutationIntent) error {
	if j == nil || j.db == nil || !validSQLIntent(intent) {
		return ErrCorrupt
	}
	return j.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(sqlContinuityBucket)
		confirmed, pending, err := readSQLContinuity(bucket)
		if err != nil || pending != nil || confirmed != intent.Before {
			return ErrConflict
		}
		wire, err := json.Marshal(intent)
		if err != nil {
			return err
		}
		return bucket.Put(sqlPendingKey, wire)
	})
}

// ConfirmSQLMutation advances the local high water only for the exact intent
// already proven durable in SQL by the caller.
func (j *Journal) ConfirmSQLMutation(intent SQLMutationIntent) error {
	if j == nil || j.db == nil || !validSQLIntent(intent) {
		return ErrCorrupt
	}
	return j.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(sqlContinuityBucket)
		confirmed, pending, err := readSQLContinuity(bucket)
		if err != nil || pending == nil || confirmed != intent.Before ||
			*pending != intent {
			return ErrConflict
		}
		wire, err := json.Marshal(intent.After)
		if err != nil {
			return err
		}
		if err := bucket.Put(sqlConfirmedKey, wire); err != nil {
			return err
		}
		return bucket.Delete(sqlPendingKey)
	})
}

// CancelSQLMutation removes an intent only after the caller proves that its
// SQL transaction rolled back and the prior state is still exact.
func (j *Journal) CancelSQLMutation(intent SQLMutationIntent) error {
	if j == nil || j.db == nil || !validSQLIntent(intent) {
		return ErrCorrupt
	}
	return j.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(sqlContinuityBucket)
		confirmed, pending, err := readSQLContinuity(bucket)
		if err != nil || pending == nil || confirmed != intent.Before ||
			*pending != intent {
			return ErrConflict
		}
		return bucket.Delete(sqlPendingKey)
	})
}

// SQLContinuityWire is canonical JSON for a SQL row comparison. The journal
// keeps its own copy; callers never reconstruct it from an uncertain result.
func SQLContinuityWire(state SQLContinuityState) ([]byte, error) {
	if !validSQLContinuity(state) {
		return nil, ErrCorrupt
	}
	return json.Marshal(state)
}
