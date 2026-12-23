// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"errors"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// WithKEMStoreInitialization authorizes a single local bootstrap. A normal
// startup must find an already initialized, correctly bound store.
func WithKEMStoreInitialization(enable bool) Option {
	return func(o *options) { o.initializeKEMStore = enable }
}

// CheckKEMStore checks the role and completed schema before offline repair.
// It never initializes tables or rewrites a marker.
func CheckKEMStore(store *db.DB, cfg *config.Config) error {
	if store == nil || store.DB == nil || cfg == nil || cfg.ACMEPoP == nil || cfg.DB == nil || isSQLAuthorityStore(cfg.DB) {
		return errors.New("invalid local KEM store")
	}
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || role.KEMSchema == "" {
		return errors.New("invalid KEM authority role")
	}
	role.Version = 3
	want, err := json.Marshal(role)
	if err != nil {
		return err
	}
	actual, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	if err != nil || !bytes.Equal(actual, want) {
		return errors.New("KEM store schema or authority mismatch")
	}
	if err := ensureExistingLocalAuthorityTables(store, false); err != nil {
		return err
	}
	if err := acmeNoSQL.CheckPoPMetadata(store); err != nil {
		return err
	}
	return acmeNoSQL.CheckOrderV3Marker(store)
}
