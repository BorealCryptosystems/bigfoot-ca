// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

var authoritySessionKey = []byte("mtc-session")
var authoritySQLContinuityKey = []byte("mtc-sql-continuity")

const maxMTCSQLOwnerRowBytes = 4096

type mtcSQLSessionRecord struct {
	Version    int      `json:"version"`
	Generation uint64   `json:"generation"`
	Token      [32]byte `json:"token"`
}

func mtcSQLLeaseIdentity(role authorityRoleRecord) ([]byte, error) {
	if role.Role != string(mtcAuthorityRole) || len(role.CAID) == 0 ||
		len(role.MirrorID) == 0 || len(role.CAPublicHash) != sha256.Size ||
		len(role.MirrorPublicHash) != sha256.Size {
		return nil, errors.New("MTC SQL lease identity is incomplete")
	}
	role.Version = 3
	return json.Marshal(role)
}

func readMTCSQLOwnerState(store *db.DB) (
	[]byte, mtcSQLSessionRecord, []byte, ledger.SQLContinuityState, error,
) {
	previous, err := store.GetBounded(authorityRoleTable,
		authoritySessionKey, maxMTCSQLOwnerRowBytes)
	var session mtcSQLSessionRecord
	if database.IsErrNotFound(err) {
		previous = nil
	} else if err != nil || json.Unmarshal(previous, &session) != nil ||
		session.Version != 1 || session.Generation == 0 ||
		session.Generation == math.MaxUint64 ||
		session.Token == [32]byte{} {
		return nil, mtcSQLSessionRecord{}, nil,
			ledger.SQLContinuityState{}, errors.New("MTC SQL session is invalid")
	}
	if previous != nil {
		canonical, marshalErr := json.Marshal(session)
		if marshalErr != nil || !bytes.Equal(previous, canonical) {
			return nil, mtcSQLSessionRecord{}, nil,
				ledger.SQLContinuityState{}, errors.New("MTC SQL session is not canonical")
		}
	}
	wire, err := store.GetBounded(authorityRoleTable,
		authoritySQLContinuityKey, maxMTCSQLOwnerRowBytes)
	if err != nil {
		return nil, mtcSQLSessionRecord{}, nil,
			ledger.SQLContinuityState{}, fmt.Errorf("read MTC SQL continuity: %w", err)
	}
	var continuity ledger.SQLContinuityState
	if json.Unmarshal(wire, &continuity) != nil {
		return nil, mtcSQLSessionRecord{}, nil,
			ledger.SQLContinuityState{}, errors.New("MTC SQL continuity is invalid")
	}
	canonical, err := ledger.SQLContinuityWire(continuity)
	if err != nil || !bytes.Equal(wire, canonical) ||
		continuity.OwnerGeneration != session.Generation ||
		continuity.Sequence == math.MaxUint64-1 {
		return nil, mtcSQLSessionRecord{}, nil,
			ledger.SQLContinuityState{}, errors.New("MTC SQL continuity and owner differ")
	}
	return previous, session, wire, continuity, nil
}

// activateSQLMTCOwner acquires one physical SQL lease and advances the durable
// generation with a single conditional SQL update. An uncertain update is
// admitted only after both rows are read back exactly. No local file or
// independently writable copy participates in the ownership decision.
func activateSQLMTCOwner(store *db.DB, cfg *config.Config,
	options *options,
) error {
	if store == nil || store.DB == nil || cfg == nil ||
		!store.SQLSchemaValidationOnly() || cfg.DB == nil ||
		cfg.DB.MaxOpenConns == 1 {
		return errors.New("MTC SQL owner needs a service store with at least two SQL connections")
	}
	role, err := configuredAuthorityRole(cfg, options)
	if err != nil || role.Role != string(mtcAuthorityRole) {
		return errors.New("MTC SQL role is unavailable")
	}
	identity, err := mtcSQLLeaseIdentity(role)
	if err != nil {
		return err
	}
	provider, ok := store.DB.(interface {
		AcquireAuthorityLease([]byte) (database.AuthorityLease, error)
	})
	if !ok {
		return errors.New("SQL driver does not support MTC session ownership")
	}
	lease, err := provider.AcquireAuthorityLease(identity)
	if err != nil {
		return err
	}
	closeOnError := func(cause error) error {
		return errors.Join(cause, lease.Close())
	}
	ownerUpdater, ok := lease.(database.FencedAuthorityLease)
	if !ok {
		return closeOnError(errors.New("MTC SQL lease cannot update its own session"))
	}
	previous, session, beforeWire, continuity, err :=
		readMTCSQLOwnerState(store)
	if err != nil {
		return closeOnError(err)
	}
	_, err = store.GetBounded(authorityRoleTable,
		[]byte(db.MTCSQLActiveEffectKey), db.MaxMTCSQLEffectRowBytes)
	if err == nil || !database.IsErrNotFound(err) {
		return closeOnError(errors.New("MTC SQL owner transfer waits for an unresolved effect"))
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return closeOnError(err)
	}
	nextSession, err := json.Marshal(mtcSQLSessionRecord{
		Version: 1, Generation: session.Generation + 1, Token: token,
	})
	if err != nil {
		return closeOnError(err)
	}
	nextContinuity := continuity
	nextContinuity.Sequence++
	nextContinuity.OwnerGeneration++
	afterWire, err := ledger.SQLContinuityWire(nextContinuity)
	if err != nil {
		return closeOnError(err)
	}
	tx := new(database.Tx)
	tx.Cmp(authorityRoleTable, authoritySQLContinuityKey, beforeWire)
	tx.Cmp(authorityRoleTable, authoritySessionKey, previous)
	tx.Cmp(authorityRoleTable, []byte(db.MTCSQLActiveEffectKey), nil)
	tx.Set(authorityRoleTable, authoritySessionKey, nextSession)
	tx.Set(authorityRoleTable, authoritySQLContinuityKey, afterWire)
	updateErr := ownerUpdater.Update(tx)
	currentSession, sessionErr := store.GetBounded(authorityRoleTable,
		authoritySessionKey, maxMTCSQLOwnerRowBytes)
	currentContinuity, continuityErr := store.GetBounded(authorityRoleTable,
		authoritySQLContinuityKey, maxMTCSQLOwnerRowBytes)
	if sessionErr != nil || continuityErr != nil ||
		!bytes.Equal(currentSession, nextSession) ||
		!bytes.Equal(currentContinuity, afterWire) {
		return closeOnError(errors.Join(updateErr,
			errors.New("MTC SQL owner transition is uncertain")))
	}
	if err := store.EnableSQLAuthorityFence(lease, authorityRoleTable,
		authoritySessionKey, nextSession); err != nil {
		return closeOnError(err)
	}
	return nil
}
