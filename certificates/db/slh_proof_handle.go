// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
)

var slhProofHandleTable = []byte("slh_proof_handle_v1")

const slhProofHandleBytes = 32

// SLHProofHandleRecord contains the non-secret binding of one administrative
// authorization handle. Expires is a Unix second no later than the proof's
// expiry. RequestSHA256 binds the exact target body; GET and DELETE use an
// empty body. Parameters contain canonical path variables and query.
type SLHProofHandleRecord struct {
	AuthorityID   string            `json:"authorityID"`
	LeafThumb     [sha256.Size]byte `json:"leafThumb"`
	AdminID       string            `json:"adminID"`
	Method        string            `json:"method"`
	Route         string            `json:"route"`
	Parameters    map[string]string `json:"parameters"`
	RequestSHA256 [sha256.Size]byte `json:"requestSHA256"`
	Expires       int64             `json:"expires"`
}

type slhProofSQLHandleStore interface {
	createHandle(context.Context, [sha256.Size]byte, []byte, time.Time) (bool, error)
	lookupHandle(context.Context, [sha256.Size]byte, int64) ([]byte, error)
	consumeHandle(context.Context, [sha256.Size]byte, []byte) (bool, error)
}

// EnableSLHProofHandles creates the handle table only when proof v1 is active.
// A classic CA without this feature does not add this schema.
func (db *DB) EnableSLHProofHandles() error {
	if db == nil || db.DB == nil || !db.slhProofCertificateIndex.Load() {
		return errors.New("SLH proof handle backend is unavailable")
	}
	if db.slhProofHandlesEnabled.Load() {
		return errors.New("SLH proof handle backend is already enabled")
	}
	sqlIndex := db.activeSLHProofSQLIndex()
	if sqlIndex == nil {
		switch db.DB.(type) {
		case *bolt.DB, *badgerV2.DB:
		default:
			return errors.New("SLH proof handle backend is not qualified")
		}
	} else if _, ok := sqlIndex.(slhProofSQLHandleStore); !ok {
		return errors.New("SLH proof SQL handle backend is not qualified")
	}
	if err := db.CreateTable(slhProofHandleTable); err != nil {
		return errors.New("SLH proof handle table is unavailable")
	}
	if !db.slhProofHandlesEnabled.CompareAndSwap(false, true) {
		return errors.New("SLH proof handle backend is already enabled")
	}
	return nil
}

func validSLHProofHandleRecord(record SLHProofHandleRecord) bool {
	return record.AuthorityID != "" && record.AdminID != "" &&
		(record.Method == "GET" || record.Method == "DELETE") &&
		record.Route != "" && record.Parameters != nil &&
		record.Expires > time.Now().Unix() &&
		record.LeafThumb != [sha256.Size]byte{}
}

// CreateSLHProofHandle returns the only copy of a random bearer. The database
// stores its SHA-256 and non-secret route binding, never the bearer itself.
// A backend error refuses the operation; it does not invent a handle.
func (db *DB) CreateSLHProofHandle(ctx context.Context,
	record SLHProofHandleRecord,
) (string, error) {
	if db == nil || !db.slhProofHandlesEnabled.Load() || ctx == nil ||
		ctx.Err() != nil || !validSLHProofHandleRecord(record) {
		return "", errors.New("SLH proof handle request is invalid")
	}
	secret := make([]byte, slhProofHandleBytes)
	if _, err := rand.Read(secret); err != nil {
		return "", errors.New("SLH proof handle randomness is unavailable")
	}
	defer clear(secret)
	key := sha256.Sum256(secret)
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxSLHProofStoredValueBytes {
		return "", errors.New("SLH proof handle encoding failed")
	}
	var created bool
	if store, ok := db.activeSLHProofSQLIndex().(slhProofSQLHandleStore); ok {
		created, err = store.createHandle(ctx, key, encoded,
			time.Unix(record.Expires, 0))
	} else {
		_, created, err = db.CmpAndSwap(slhProofHandleTable,
			key[:], nil, encoded)
	}
	if err != nil || !created {
		return "", errors.New("SLH proof handle store is unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

func slhProofHandleKey(handle string) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(handle) != base64.RawURLEncoding.EncodedLen(slhProofHandleBytes) {
		return zero, errors.New("SLH proof handle is invalid")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(handle)
	if err != nil || len(decoded) != slhProofHandleBytes {
		return zero, errors.New("SLH proof handle is invalid")
	}
	defer clear(decoded)
	return sha256.Sum256(decoded), nil
}

// LookupSLHProofHandle returns a non-secret record for current authorization.
// The caller must revalidate the administrative identity and route before
// ConsumeSLHProofHandle. A consumed or corrupt record is refused.
func (db *DB) LookupSLHProofHandle(ctx context.Context,
	handle string, maxBytes int64,
) (SLHProofHandleRecord, error) {
	var record SLHProofHandleRecord
	key, err := slhProofHandleKey(handle)
	if err != nil || db == nil || !db.slhProofHandlesEnabled.Load() ||
		ctx == nil || ctx.Err() != nil || maxBytes <= 0 {
		return record, errors.New("SLH proof handle is invalid")
	}
	var encoded []byte
	if store, ok := db.activeSLHProofSQLIndex().(slhProofSQLHandleStore); ok {
		encoded, err = store.lookupHandle(ctx, key, maxBytes)
	} else {
		encoded, err = db.GetBounded(slhProofHandleTable, key[:],
			maxSLHProofStoredValueBytes)
	}
	if err != nil || int64(len(encoded)) > maxBytes ||
		json.Unmarshal(encoded, &record) != nil ||
		!validSLHProofHandleRecord(record) {
		return SLHProofHandleRecord{}, errors.New("SLH proof handle is unavailable")
	}
	return record, nil
}

// ConsumeSLHProofHandle atomically marks a previously authorized handle used.
// A competing rachat returns false. No retry can make an uncertain database
// write into a second success.
func (db *DB) ConsumeSLHProofHandle(ctx context.Context, handle string,
	record SLHProofHandleRecord,
) (bool, error) {
	key, err := slhProofHandleKey(handle)
	if err != nil || db == nil || !db.slhProofHandlesEnabled.Load() ||
		ctx == nil || ctx.Err() != nil || !validSLHProofHandleRecord(record) {
		return false, errors.New("SLH proof handle is invalid")
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return false, errors.New("SLH proof handle encoding failed")
	}
	if store, ok := db.activeSLHProofSQLIndex().(slhProofSQLHandleStore); ok {
		consumed, err := store.consumeHandle(ctx, key, encoded)
		if err != nil || !consumed {
			return consumed, err
		}
		if time.Now().Unix() >= record.Expires {
			return false, errors.New("SLH proof handle expired during consumption")
		}
		return true, nil
	}
	// A qualified local backend has one active CA instance. Serializing
	// contenders on this DB prevents Badger's transaction conflict from
	// surfacing as an indeterminate result for the same handle.
	db.slhProofHandleMu.Lock()
	defer db.slhProofHandleMu.Unlock()
	_, consumed, err := db.CmpAndSwap(slhProofHandleTable, key[:],
		encoded, []byte{1})
	if err != nil {
		return false, errors.New("SLH proof handle store is unavailable")
	}
	if consumed && time.Now().Unix() >= record.Expires {
		return false, errors.New("SLH proof handle expired during consumption")
	}
	return consumed, nil
}
