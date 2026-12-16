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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

var authoritySessionKey = []byte("mtc-session")
var authoritySQLContinuityKey = []byte("mtc-sql-continuity")

type mtcSQLSessionRecord struct {
	Version    int      `json:"version"`
	Generation uint64   `json:"generation"`
	Token      [32]byte `json:"token"`
}

// activateSQLMTCOwner binds a pinned SQL advisory lock to a durable
// generation. Every later store mutation checks this exact generation inside
// its SQL transaction. A former owner cannot write after a new owner claims
// the same authority, even if an earlier request is still in flight.
func activateSQLMTCOwner(store *db.DB, cfg *config.Config,
	options *options,
) error {
	if store == nil || store.DB == nil || cfg == nil ||
		!store.SQLSchemaValidationOnly() || cfg.DB == nil ||
		cfg.DB.MaxOpenConns == 1 {
		return errors.New("MTC SQL owner needs a service store with at least two SQL connections")
	}
	role, err := configuredAuthorityRole(cfg, options)
	if err != nil || role.Role != "mtc" {
		return errors.New("MTC SQL role is unavailable")
	}
	identity, err := json.Marshal(role)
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
	maxEntries := uint64(0)
	if cfg.MTC != nil {
		maxEntries = cfg.MTC.MaxEntries
	} else if options != nil && options.mtc != nil {
		maxEntries = options.mtc.Runtime.MaxEntries
	}
	journal, err := ledger.Open(role.JournalPath, role.Origin, maxEntries)
	if err != nil {
		return errors.Join(err, lease.Close())
	}
	closeOnError := func(cause error) error {
		return errors.Join(cause, journal.Close(), lease.Close())
	}
	previous, err := store.Get(authorityRoleTable, authoritySessionKey)
	var generation uint64
	if err == nil {
		var record mtcSQLSessionRecord
		if json.Unmarshal(previous, &record) != nil || record.Version != 1 ||
			record.Generation == 0 || record.Generation == math.MaxUint64 ||
			record.Token == [32]byte{} {
			return closeOnError(errors.New("MTC SQL session state is invalid"))
		}
		generation = record.Generation
	} else if !database.IsErrNotFound(err) {
		return closeOnError(fmt.Errorf("read MTC SQL session: %w", err))
	}
	confirmed, pending, err := journal.SQLContinuity()
	if err != nil {
		return closeOnError(err)
	}
	storedContinuity, err := store.Get(authorityRoleTable,
		authoritySQLContinuityKey)
	if err != nil {
		return closeOnError(fmt.Errorf("read MTC SQL continuity: %w", err))
	}
	if pending != nil {
		if pending.Kind != "owner" {
			confirmed, err = store.ReconcileSQLMTCMutation(journal,
				*pending, storedContinuity)
			if err != nil {
				return closeOnError(fmt.Errorf("reconcile MTC SQL mutation: %w", err))
			}
			pending = nil
		}
	}
	if pending != nil {
		afterWire, wireErr := ledger.SQLContinuityWire(pending.After)
		beforeWire, priorErr := ledger.SQLContinuityWire(pending.Before)
		if wireErr != nil || priorErr != nil {
			return closeOnError(errors.New("MTC SQL owner intention is invalid"))
		}
		switch {
		case bytes.Equal(storedContinuity, afterWire) &&
			generation == pending.After.OwnerGeneration &&
			sha256.Sum256(previous) == pending.PayloadDigest:
			if err := journal.ConfirmSQLMutation(*pending); err != nil {
				return closeOnError(err)
			}
			confirmed = pending.After
		case bytes.Equal(storedContinuity, beforeWire) &&
			generation == pending.Before.OwnerGeneration:
			if err := journal.CancelSQLMutation(*pending); err != nil {
				return closeOnError(err)
			}
		default:
			return closeOnError(errors.New("MTC SQL owner intention and database disagree"))
		}
	}
	beforeWire, err := ledger.SQLContinuityWire(confirmed)
	if err != nil || !bytes.Equal(storedContinuity, beforeWire) ||
		confirmed.OwnerGeneration != generation {
		return closeOnError(errors.New("MTC SQL continuity differs from the independent journal"))
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return closeOnError(err)
	}
	next, err := json.Marshal(mtcSQLSessionRecord{
		Version: 1, Generation: generation + 1, Token: token,
	})
	if err != nil {
		return closeOnError(err)
	}
	after := confirmed
	after.Sequence++
	after.OwnerGeneration++
	afterWire, err := ledger.SQLContinuityWire(after)
	if err != nil {
		return closeOnError(err)
	}
	intent := ledger.SQLMutationIntent{
		Kind: "owner", ObjectID: role.Origin,
		PayloadDigest: sha256.Sum256(next),
		Before:        confirmed, After: after,
	}
	if err := journal.BeginSQLMutation(intent); err != nil {
		return closeOnError(err)
	}
	transaction := new(database.Tx)
	transaction.Cmp(authorityRoleTable, authoritySQLContinuityKey,
		beforeWire)
	transaction.Cmp(authorityRoleTable, authoritySessionKey, previous)
	transaction.Set(authorityRoleTable, authoritySessionKey, next)
	transaction.Set(authorityRoleTable, authoritySQLContinuityKey,
		afterWire)
	updateErr := store.Update(transaction)
	currentSession, sessionErr := store.Get(authorityRoleTable,
		authoritySessionKey)
	currentContinuity, continuityErr := store.Get(authorityRoleTable,
		authoritySQLContinuityKey)
	if sessionErr != nil || continuityErr != nil ||
		!bytes.Equal(currentSession, next) ||
		!bytes.Equal(currentContinuity, afterWire) {
		if updateErr != nil && bytes.Equal(currentSession, previous) &&
			bytes.Equal(currentContinuity, beforeWire) {
			return closeOnError(errors.Join(updateErr,
				journal.CancelSQLMutation(intent)))
		}
		return closeOnError(errors.New("MTC SQL owner transition is uncertain"))
	}
	if err := journal.ConfirmSQLMutation(intent); err != nil {
		return closeOnError(err)
	}
	if err := journal.Close(); err != nil {
		return errors.Join(err, lease.Close())
	}
	if err := store.EnableSQLAuthorityFence(lease,
		authorityRoleTable, authoritySessionKey, next); err != nil {
		return errors.Join(err, lease.Close())
	}
	return nil
}
