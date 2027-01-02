//go:build js && wasm && nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"runtime"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// linkMemory uses the same enrollment and possession check as a native caller.
// The build check retains this function without inventing enrollment credentials.
func linkMemory(ctx context.Context, site registry.Site, csr []byte, verify registry.PossessionCheck) (*registry.Store, error) {
	handle, err := nosql.New("memory", "")
	if err != nil {
		return nil, err
	}
	db, ok := handle.(database.TransactionalDB)
	if !ok {
		handle.Close()
		return nil, registry.ErrStore
	}
	if err = registry.PrepareDatabaseSchema(db, site); err != nil {
		db.Close()
		return nil, err
	}
	cfg, err := registry.InitializeDatabase(ctx, db, site, csr, verify)
	if err != nil {
		db.Close()
		return nil, err
	}
	store, err := registry.OpenDatabase(db, cfg)
	if err != nil {
		db.Close()
	}
	return store, err
}

// Function values are link roots only. No server or JS bridge is started.
var roots = []any{
	linkMemory,
	issuers.Open, (*issuers.Catalog).Activate, (*issuers.Catalog).SignCRL,
	(*authority.Authority).SignWithContext, (*authority.Authority).Revoke,
	(*authority.Authority).PreviewIssuerRevision,
	(*ca.AdminClient).ActivateIssuerRevisionWithContext,
	(*ca.AdminClient).PopulationWithContext,
	(*registry.Guard).ActivatePopulation,
}

func main() { runtime.KeepAlive(roots) }
