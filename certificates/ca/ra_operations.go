// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
)

// InitializeRAOperations upgrades an already initialized classical store
// offline. The normal start path never synthesizes a missing journal.
func InitializeRAOperations(cfg *config.Config) error {
	return offlineRA(cfg, nil)
}

// CloseRAReservation refuses every operation whose signer may have run.
func CloseRAReservation(cfg *config.Config, id, owner, digest string) error {
	return offlineRA(cfg, func(store *db.DB) error {
		if e := ensureAuthorityRole(store, cfg, &options{}); e != nil {
			return e
		}
		return ra.CloseReservation(store, cfg, id, owner, digest)
	})
}

func offlineRA(cfg *config.Config, closeReservation func(*db.DB) error) (out error) {
	if cfg == nil || cfg.RAOperations == nil || cfg.ValidateRAOperations() != nil {
		return errors.New("RA configuration required")
	}
	scope, e := nosql.ClockedDriverScope(cfg.DB.Type)
	if e != nil {
		return errors.New("RA transaction clock is unavailable")
	}
	if scope == database.ExclusiveFileTransactions {
		info, e := os.Lstat(cfg.DB.DataSource)
		if e != nil || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("existing local authority required")
		}
		if _, e := nosql.InspectLocalStore(cfg.DB.Type, cfg.DB.DataSource, cfg.DB.ValueDir); e != nil {
			return errors.New("existing local authority required")
		}
	}
	store, e := db.OpenForRole(cfg.DB)
	if e != nil {
		return errors.New("cannot open RA authority")
	}
	defer func() { out = errors.Join(out, store.Shutdown()) }()
	if closeReservation != nil {
		return closeReservation(store)
	}
	previous, e := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	if e != nil {
		return errors.New("existing authority required")
	}
	base := *cfg
	base.RAOperations = nil
	if e = ensureAuthorityRole(store, &base, &options{}); e != nil {
		return e
	}
	role, e := configuredAuthorityRole(cfg, &options{})
	if e != nil {
		return e
	}
	role.Version = 3
	next, e := json.Marshal(role)
	if e != nil {
		return e
	}
	return ra.Initialize(store, cfg, previous, next)
}
