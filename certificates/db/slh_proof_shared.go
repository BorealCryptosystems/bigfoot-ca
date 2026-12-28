// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// sharedSLHProofStore borrows the configured nosql handle.
// Closing this view never closes the authority's store.
type sharedSLHProofStore struct {
	database *DB
	records  database.ClaimedRecords
	closed   atomic.Bool
}

// newSharedSLHProofReplayStore borrows the configured owner's qualified
// nosql record capability. It preserves source binding and closure ownership.
func newSharedSLHProofReplayStore(owner *DB, driver, dataSource,
	databaseName string,
) (*sharedSLHProofStore, error) {
	if owner == nil || owner.DB == nil ||
		dataSource == "" {
		return nil, errors.New("SLH proof shared nosql backend is not qualified")
	}
	configured, err := nosql.CanonicalDriver(driver)
	if err != nil || configured != owner.proofDriver ||
		database.ScopeOf(owner.DB) != database.SharedTransactions {
		return nil, errors.New("SLH proof store configuration differs from the owner")
	}
	if err := nosql.ValidateDriverHandle(configured, owner.DB); err != nil {
		return nil, err
	}
	if owner.proofSource != sha256.Sum256([]byte(dataSource)) ||
		owner.proofDatabase != databaseName {
		return nil, errors.New("SLH proof configuration differs from the authority")
	}
	records, ok := owner.DB.(database.ClaimedRecords)
	if !ok {
		return nil, errors.New("SLH proof record operations are unavailable")
	}
	if err := owner.CreateTable(slhProofReplayTable); err != nil {
		return nil, errors.New("SLH proof shared nosql replay table is unavailable")
	}
	return &sharedSLHProofStore{
		database: owner,
		records:  records,
	}, nil
}

// ReserveSLHProof inserts a jti once across all CA instances sharing the
// logical authority and shared nosql database. An ambiguous database failure
// refuses the operation; retrying the same jti cannot create a second row.
func (store *sharedSLHProofStore) ReserveSLHProof(
	authorityID, subject, jti, compact string, expires time.Time,
) (bool, error) {
	if store == nil || store.records == nil || store.closed.Load() || authorityID == "" ||
		subject == "" || jti == "" || compact == "" ||
		len(authorityID) > maxSLHProofStoredValueBytes || len(subject) > maxSLHProofStoredValueBytes ||
		len(jti) > maxSLHProofStoredValueBytes || len(compact) > maxSLHProofStoredValueBytes ||
		!expires.After(time.Now()) {
		return false, errors.New("SLH proof replay reservation is invalid")
	}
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

	// The proof expiry is a concrete upper bound on useful DB work. The
	// application never reports a timeout as a successful reservation.
	ctx, cancel := context.WithDeadline(context.Background(), expires)
	defer cancel()
	inserted, err := store.records.InsertClaimedContext(ctx, slhProofReplayTable, keyDigest[:], value)
	if err != nil {
		return inserted, err
	}
	if inserted && !time.Now().Before(expires) {
		return false, errors.New("SLH proof expired before replay reservation completed")
	}
	return inserted, nil
}

// Close disables this borrowed view without closing the authority store.
func (store *sharedSLHProofStore) Close() error {
	if store != nil {
		store.closed.Store(true)
	}
	return nil
}
