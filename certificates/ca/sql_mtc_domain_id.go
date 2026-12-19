// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

var mtcSQLDomainIDKey = []byte("domain-id-v1")
var mtcSQLDomainIDTable = []byte("bigfoot_mtc_domain_id_v1")

// MTCSQLDomainIDs bind an MTC authority to the independently restorable SQL
// domains prepared before authority initialization. They are public identities,
// not authentication secrets or substitutes for the SQL target preflight.
type MTCSQLDomainIDs struct {
	View   [sha256.Size]byte
	State  [sha256.Size]byte
	Anchor [sha256.Size]byte
}

func (ids MTCSQLDomainIDs) validate(lifecycle bool) error {
	var zero [sha256.Size]byte
	if ids.View == zero {
		return errors.New("MTC SQL signing view domain ID is absent")
	}
	if !lifecycle {
		if ids.State != zero || ids.Anchor != zero {
			return errors.New("MTC SQL lifecycle domain IDs require lifecycle configuration")
		}
		return nil
	}
	if ids.State == zero || ids.Anchor == zero || ids.View == ids.State ||
		ids.View == ids.Anchor || ids.State == ids.Anchor {
		return errors.New("MTC SQL lifecycle domain IDs are absent or duplicated")
	}
	return nil
}

func newMTCSQLDomainID() ([sha256.Size]byte, error) {
	var id [sha256.Size]byte
	if _, err := rand.Read(id[:]); err != nil {
		return id, errors.New("MTC SQL domain ID generation failed")
	}
	if id == ([sha256.Size]byte{}) {
		return id, errors.New("MTC SQL domain ID generation returned zero")
	}
	return id, nil
}

func readMTCSQLDomainID(store *db.DB) ([sha256.Size]byte, error) {
	var id [sha256.Size]byte
	if store == nil {
		return id, errors.New("MTC SQL domain store is unavailable")
	}
	markers, err := store.ListPage(emptySQLInitTable, nil, 1, sha256.Size)
	if err != nil || len(markers) != 0 {
		return id, errors.New("MTC SQL domain initialization marker is present or unavailable")
	}
	entries, err := store.ListPage(mtcSQLDomainIDTable, nil, 2, sha256.Size)
	if err != nil || len(entries) != 1 || entries[0] == nil ||
		!bytes.Equal(entries[0].Key, mtcSQLDomainIDKey) ||
		len(entries[0].Value) != sha256.Size {
		return id, errors.New("MTC SQL domain ID is absent or initialization is inconsistent")
	}
	copy(id[:], entries[0].Value)
	if id == ([sha256.Size]byte{}) {
		return id, errors.New("MTC SQL domain ID is zero")
	}
	return id, nil
}

// preflightMTCSQLDomains rejects a substituted domain before the fenced
// runtime reconciles any previously reserved publication effect. The normal
// runtime open checks each domain again on the handles it actually uses.
func preflightMTCSQLDomains(ctx context.Context, cfg *config.Config,
	ids MTCSQLDomainIDs,
) error {
	if ctx == nil {
		return errors.New("MTC SQL domain preflight context is absent")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if cfg == nil || cfg.MTC == nil ||
		ids.validate(cfg.MTC.Lifecycle != nil) != nil {
		return errors.New("MTC SQL domain preflight configuration is invalid")
	}
	stores := []*db.Config{cfg.MTC.ViewStore}
	expected := [][sha256.Size]byte{ids.View}
	if lifecycle := cfg.MTC.Lifecycle; lifecycle != nil {
		stores = append(stores, lifecycle.StateStore,
			lifecycle.AnchorStore)
		expected = append(expected, ids.State, ids.Anchor)
	}
	for index, storeConfig := range stores {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !isSQLAuthorityStore(storeConfig) {
			return errors.New("MTC SQL domain preflight store is invalid")
		}
		store, err := db.OpenForRole(storeConfig)
		if err != nil {
			return errors.New("MTC SQL domain preflight store is unavailable")
		}
		actual, readErr := readMTCSQLDomainID(store)
		closeErr := store.Shutdown()
		if readErr != nil || closeErr != nil || actual != expected[index] {
			return errors.New("MTC SQL domain differs from authority role")
		}
	}
	return ctx.Err()
}

// MTCSQLDomainID reads the durable ID of an initialized view or lifecycle
// domain. It never performs DDL or changes the selected store.
func MTCSQLDomainID(ctx context.Context, cfg *config.Config,
	selected string, initDB *db.Config,
) (id [sha256.Size]byte, err error) {
	if ctx == nil {
		return id, errors.New("MTC SQL domain inspection context is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return id, err
	}
	var runtimeDB *db.Config
	switch selected {
	case "view":
		if cfg == nil || cfg.MTC == nil {
			return id, errors.New("MTC SQL view configuration is unavailable")
		}
		runtimeDB = cfg.MTC.ViewStore
	case string(MTCLifecycleSQLState), string(MTCLifecycleSQLAnchor):
		runtimeDB, err = configuredMTCLifecycleStore(cfg,
			MTCLifecycleSQLStore(selected))
		if err != nil {
			return id, err
		}
	default:
		return id, errors.New("MTC SQL domain selection is invalid")
	}
	if err := validateMTCLifecycleInitTarget(runtimeDB, initDB); err != nil {
		return id, err
	}
	store, err := db.OpenForRole(initDB)
	if err != nil {
		return id, err
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	id, err = readMTCSQLDomainID(store)
	if err != nil {
		return id, err
	}
	return id, ctx.Err()
}
