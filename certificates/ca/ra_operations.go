// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
)

// InitializeRAOperations upgrades an already initialized classical store
// offline. The normal start path never synthesizes a missing journal.
func InitializeRAOperations(cfg *config.Config) (out error) {
	if cfg == nil || cfg.RAOperations == nil || cfg.ValidateRAOperations() != nil {
		return errors.New("RA configuration required")
	}
	if cfg.DB.Type == "bbolt" {
		info, e := os.Lstat(cfg.DB.DataSource)
		if e != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("existing bbolt authority required")
		}
	}
	store, e := db.OpenForRole(cfg.DB)
	if e != nil {
		return errors.New("cannot open RA authority")
	}
	defer func() { out = errors.Join(out, store.Close()) }()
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
