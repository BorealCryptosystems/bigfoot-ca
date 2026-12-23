// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func acquireSQLAdminLease(store *db.DB, cfg *config.Config, opts *options) error {
	role, err := configuredAuthorityRole(cfg, opts)
	if err != nil || !role.ExclusiveSQLAdmin || role.Role != string(classicAuthorityRole) {
		return errors.New("exclusive SQL administration role unavailable")
	}
	role.Version = 3
	wire, err := json.Marshal(role)
	if err != nil {
		return err
	}
	return store.AcquireSQLAdminLease(role.CAID, authorityRoleTable, authorityRoleKey, wire)
}

func requireSQLAdminLease(store *db.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if store.SQLAdminLeaseHealth() != nil {
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "authority session unavailable", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
