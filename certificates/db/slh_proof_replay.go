// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	badger "github.com/dgraph-io/badger/v2"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
)

var slhProofReplayTable = []byte("slh_proof_replay_v1")

// SLHProofReplayStore atomically reserves a versioned proof identifier. Its
// implementation determines whether the reservation is local or shared.
type SLHProofReplayStore interface {
	ReserveSLHProof(authorityID, subject, jti, compact string,
		expires time.Time) (bool, error)
}

type localSLHProofReplayStore struct {
	database *DB
}

// NewLocalSLHProofReplayStore selects the qualified single-active-writer
// drivers. It never treats an SQL driver's inherited CAS as an atomic
// multi-instance replay reservation.
func NewLocalSLHProofReplayStore(database *DB, driver string) (SLHProofReplayStore, error) {
	if database == nil || database.DB == nil {
		return nil, errors.New("SLH proof replay backend is not qualified")
	}
	switch database.DB.(type) {
	case *bolt.DB:
		if driver != "bbolt" {
			return nil, errors.New("SLH proof replay backend is not qualified")
		}
	case *badgerV2.DB:
		if driver != "badgerv2" {
			return nil, errors.New("SLH proof replay backend is not qualified")
		}
	default:
		return nil, errors.New("SLH proof replay backend is not qualified")
	}
	if err := database.CreateTable(slhProofReplayTable); err != nil {
		return nil, errors.New("SLH proof replay table is unavailable")
	}
	return &localSLHProofReplayStore{database: database}, nil
}

// ReserveSLHProof consumes a verified and authorized proof identifier once.
// A false result means another request already reserved it. The persisted
// value is only the expiry and SHA-256 of the JWS, not the bearer itself.
// Expired entries are retained; no background cleanup process is started.
func (store *localSLHProofReplayStore) ReserveSLHProof(authorityID, subject, jti, compact string,
	expires time.Time,
) (bool, error) {
	if store == nil || store.database == nil || store.database.DB == nil ||
		authorityID == "" || subject == "" ||
		jti == "" || compact == "" || !expires.After(time.Now()) {
		return false, errors.New("SLH proof replay reservation is invalid")
	}
	// jti is unique across subjects and provisioners of the logical authority.
	// Subject is validated before reservation but is not part of the replay key.
	var keyMaterial []byte
	for _, field := range []string{"bigfoot-ca/slh-proof-v1", authorityID, jti} {
		keyMaterial = binary.BigEndian.AppendUint64(keyMaterial, uint64(len(field)))
		keyMaterial = append(keyMaterial, field...)
	}
	keyDigest := sha256.Sum256(keyMaterial)
	tokenDigest := sha256.Sum256([]byte(compact))
	value := make([]byte, 8+sha256.Size)
	binary.BigEndian.PutUint64(value[:8], uint64(expires.Unix()))
	copy(value[8:], tokenDigest[:])
	_, reserved, err := store.database.CmpAndSwap(slhProofReplayTable, keyDigest[:], nil, value)
	if errors.Is(err, badger.ErrConflict) {
		// Badger reports a concurrent commit as a conflict. It is a normal
		// replay refusal only when the competing reservation is now durable.
		_, lookupErr := store.database.Get(slhProofReplayTable, keyDigest[:])
		if lookupErr == nil {
			return false, nil
		}
		if database.IsErrNotFound(lookupErr) {
			return false, errors.New("SLH proof replay reservation conflicted")
		}
		return false, errors.New("SLH proof replay database is unavailable")
	}
	if err != nil {
		return false, errors.New("SLH proof replay database is unavailable")
	}
	return reserved, nil
}
