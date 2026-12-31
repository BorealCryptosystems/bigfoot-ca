//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"path/filepath"
)

// InspectInventory reads a stopped, initialized local site under its
// existing owner lock. The caller supplies the independently pinned config
// and must stop all writers first. No initializer, recovery, repair, signer
// or publication routine runs. Failure returns no partial report.
func InspectInventory(ctx context.Context, dir string, c Config, limits InventoryLimits) (out PublicInventory, err error) {
	if ctx == nil || !c.valid() || limits.MaxRows < 1 || limits.MaxBytes < 1 {
		return out, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	owner, err := acquire(dir, c.Site)
	if err != nil {
		return out, err
	}
	defer func() {
		if owner.Close() != nil {
			out, err = PublicInventory{}, ErrStore
		}
	}()
	for _, name := range []string{bindingFile, sealedFile, configFile} {
		if matches(dir, name, c) != nil {
			return out, ErrConflict
		}
	}
	path := filepath.Join(dir, dataDir)
	if !privateDir(path) || checkRestoreFiles(dir, c) != nil {
		return out, ErrStore
	}
	b, err := openDB(path, c.Site.Engine, false, true)
	if err != nil {
		return out, err
	}
	defer func() {
		if b.close() != nil {
			out, err = PublicInventory{}, ErrStore
		}
	}()
	s := &Store{config: c}
	err = b.view(func(tx transaction) error {
		if err := checkLiveFiles(tx, dir, c, false); err != nil {
			return err
		}
		out, err = s.publicInventory(ctx, tx, limits)
		return err
	})
	if err != nil {
		return PublicInventory{}, err
	}
	return out, nil
}
