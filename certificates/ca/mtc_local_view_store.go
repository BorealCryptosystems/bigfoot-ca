// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"os"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// The already validated configuration names an independent existing store.
// Native journal recovery may occur on opening, but no MTC operation is
// allowed until the exact namespace and durable bindings have been checked.
func openMTCLocalViewStore(cfg *authoritydb.Config, tables ...[]byte) (*authoritydb.DB, error) {
	if cfg == nil || cfg.DataSource == "" {
		return nil, errMTCServices
	}
	for _, path := range []string{cfg.DataSource, cfg.ValueDir} {
		if path == "" {
			continue
		}
		if _, err := os.Lstat(path); err != nil {
			return nil, errors.New("MTC local signing view is unavailable")
		}
	}
	store, err := authoritydb.OpenForRole(cfg)
	if err != nil {
		return nil, err
	}
	inspector, ok := store.DB.(interface {
		HasOnlyTables(...[]byte) (bool, error)
	})
	if !ok {
		return nil, errors.Join(errMTCServices, store.Shutdown())
	}
	exact, err := inspector.HasOnlyTables(tables...)
	if err != nil || !exact {
		return nil, errors.Join(errMTCServices, err, store.Shutdown())
	}
	return store, nil
}
