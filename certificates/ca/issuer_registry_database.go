// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// IssuerRegistryDatabase selects a shared registry through NoSQL, independently
// of the authority database. DataSourceFile contains the native connection
// string in an owner-only file; neither manifests nor registry records carry it.
// Pool and timeout semantics are those of the existing NoSQL configuration.
type IssuerRegistryDatabase struct {
	Type                string `json:"type"`
	DataSourceFile      string `json:"dataSourceFile"`
	Database            string `json:"database,omitempty"`
	MaxOpenConns        int    `json:"maxOpenConns,omitempty"`
	SQLOperationTimeout string `json:"sqlOperationTimeout,omitempty"`
}

func validIssuerRegistrySelection(engine registry.Engine, cfg *IssuerRegistryDatabase) bool {
	if cfg == nil {
		return engine == registry.Bolt || engine == registry.BadgerV1 || engine == registry.BadgerV2
	}
	if (engine != registry.PostgreSQL && engine != registry.MySQL) || cfg.Type != string(engine) ||
		!issuerFilePath(cfg.DataSourceFile) || cfg.MaxOpenConns < 0 {
		return false
	}
	if cfg.SQLOperationTimeout != "" {
		duration, err := time.ParseDuration(cfg.SQLOperationTimeout)
		if err != nil || duration <= 0 {
			return false
		}
	}
	return true
}

func openIssuerDatabase(engine registry.Engine, cfg *IssuerRegistryDatabase, prepare bool) (database.TransactionalDB, error) {
	if cfg == nil || !validIssuerRegistrySelection(engine, cfg) {
		return nil, ErrIssuerServiceFile
	}
	if _, err := nosql.DriverScope(string(engine)); err != nil {
		return nil, err
	}
	raw, err := maintenancecli.ReadOwnerOnlyFile(cfg.DataSourceFile, 4096)
	if err != nil {
		return nil, ErrIssuerServiceFile
	}
	defer clear(raw)
	dsn := bytes.TrimRight(raw, "\r\n")
	if len(dsn) == 0 || bytes.ContainsAny(dsn, "\r\n\x00") {
		return nil, ErrIssuerServiceFile
	}
	opts := []nosql.Option{nosql.WithDatabase(cfg.Database), nosql.WithMaxOpenConns(cfg.MaxOpenConns)}
	if !prepare {
		opts = append(opts, nosql.WithSQLSchemaValidationOnly())
	}
	if cfg.SQLOperationTimeout != "" {
		duration, err := time.ParseDuration(cfg.SQLOperationTimeout)
		if err != nil {
			return nil, ErrIssuerServiceFile
		}
		opts = append(opts, nosql.WithSQLOperationTimeout(duration))
	}
	opened, err := nosql.New(cfg.Type, string(dsn), opts...)
	if err != nil {
		// Native connection errors may contain credentials or server details.
		// NoSQL drivers release failed opens themselves; no owned handle was
		// returned. Calling Close on an unopened native driver is invalid.
		return nil, ErrIssuerServiceFile
	}
	atomic, ok := opened.(database.TransactionalDB)
	if !ok {
		_ = opened.Close()
		return nil, ErrIssuerServiceFile
	}
	return atomic, nil
}

func openIssuerRegistry(directory string, cfg registry.Config, connection *IssuerRegistryDatabase) (*registry.Store, error) {
	if !validIssuerRegistrySelection(cfg.Site.Engine, connection) {
		return nil, ErrIssuerServiceFile
	}
	if connection == nil {
		return registry.Open(directory, cfg)
	}
	local, err := registry.Published(directory)
	if err != nil || local != cfg {
		return nil, registry.ErrStore
	}
	opened, err := openIssuerDatabase(cfg.Site.Engine, connection, false)
	if err != nil {
		return nil, err
	}
	store, err := registry.OpenDatabase(opened, cfg)
	if err != nil {
		_ = opened.Close()
		return nil, registry.ErrStore
	}
	return store, nil
}

func initializeIssuerStorage(ctx context.Context, directory string, doc IssuerInitializationFile, raw []byte,
	source issuers.Source, name, spki []byte) (cfg registry.Config, csr []byte, err error) {
	var empty registry.Config
	site, err := registry.Begin(directory, doc.Engine, source.Reference(), sha256.Sum256(raw))
	if err != nil {
		return empty, nil, err
	}
	var shared database.TransactionalDB
	if doc.RegistryDatabase != nil {
		shared, err = openIssuerDatabase(doc.Engine, doc.RegistryDatabase, true)
		if err != nil {
			return empty, nil, err
		}
		defer func() {
			if closeErr := shared.Close(); closeErr != nil {
				cfg = empty
				csr = nil
				err = errors.Join(err, registry.ErrUncertain)
			}
		}()
		if err := registry.PrepareDatabaseSchema(shared, site); err != nil {
			return empty, nil, registry.ErrStore
		}
	}
	if err := ctx.Err(); err != nil {
		return empty, nil, err
	}
	csr, err = source.CreateCSR(name, spki)
	if err != nil {
		return empty, nil, err
	}
	if err := ctx.Err(); err != nil {
		return empty, nil, err
	}
	var proofErr error
	verify := func(site registry.Site, spki, challenge []byte) error {
		proofErr = source.CheckPossession(site, spki, challenge)
		return proofErr
	}
	if shared == nil {
		cfg, err = registry.Resume(directory, site, csr, verify)
	} else {
		cfg, err = registry.ResumeDatabase(ctx, directory, shared, site, csr, verify)
	}
	if err != nil {
		if errors.Is(err, registry.ErrStore) {
			err = registry.ErrStore
		}
		return empty, nil, errors.Join(err, proofErr)
	}
	return cfg, csr, nil
}
