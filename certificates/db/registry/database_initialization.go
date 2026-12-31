//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/smallstep/nosql/database"
)

// ResumeDatabase binds the existing local intent to its exact CSR in NoSQL.
// No local data store is created. Public markers are published only after the
// transaction is confirmed; repeating with the same CSR can complete those
// markers without signing again. It never authorizes repeating CSR generation.
// The caller owns the separately prepared NoSQL connection.
func ResumeDatabase(ctx context.Context, dir string, db database.TransactionalDB, site Site, csr []byte, verify PossessionCheck) (Config, error) {
	if ctx == nil || db == nil || verify == nil || (site.Engine != PostgreSQL && site.Engine != MySQL) {
		return Config{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	owner, err := acquire(dir, site)
	if err != nil {
		return Config{}, err
	}
	defer owner.Close()
	cfg, _, err := validateEnrollment(site, csr)
	if err != nil {
		return Config{}, err
	}
	if err := databaseBinding(db, site); err != nil {
		return Config{}, err
	}
	// A stale local data directory is never interpreted as a fallback.
	if _, err := os.Lstat(filepath.Join(dir, dataDir)); !errors.Is(err, os.ErrNotExist) {
		return Config{}, ErrConflict
	}
	complete := matches(dir, configFile, cfg)
	if complete != nil && complete != ErrMissing {
		return Config{}, complete
	}
	if complete == ErrMissing && !pendingLayout(dir) {
		return Config{}, ErrStore
	}
	for _, name := range []string{bindingFile, sealedFile} {
		if err := matches(dir, name, cfg); err != nil && (err != ErrMissing || complete == nil) {
			return Config{}, err
		}
	}
	present := false
	err = db.View(ctx, registryLimits, func(tx database.ReadTransaction) error {
		_, err := tx.Get(databaseTable(site), encode([]byte("site")))
		if database.IsErrNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		present = true
		adapted := databaseTransaction(tx, nil, databaseTable(site))
		if err := checkMode(adapted, cfg, false); err != nil {
			return err
		}
		stored, err := adapted.get(cfg.index("initial-csr", site.Attempt[:]))
		if err != nil || !bytes.Equal(stored, csr) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return Config{}, ErrStore
	}
	if !present {
		if complete == nil || matches(dir, sealedFile, cfg) == nil {
			return Config{}, ErrStore
		}
		if _, err := InitializeDatabase(ctx, db, site, csr, verify); err != nil {
			if errors.Is(err, ErrInvalid) {
				return Config{}, ErrInvalid
			}
			if !errors.Is(err, ErrStore) && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return Config{}, err
			}
			return Config{}, ErrUncertain
		}
	}
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	for _, name := range []string{bindingFile, sealedFile, configFile} {
		if err := matches(dir, name, cfg); err == ErrMissing {
			if err := publish(dir, name, cfg); err != nil {
				return Config{}, err
			}
		} else if err != nil {
			return Config{}, err
		}
	}
	return cfg, nil
}
