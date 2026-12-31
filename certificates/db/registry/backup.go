//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func independentPath(src, dst string) bool {
	if !filepath.IsAbs(src) || !filepath.IsAbs(dst) || src != filepath.Clean(src) || dst != filepath.Clean(dst) {
		return false
	}
	a, err := filepath.EvalSymlinks(src)
	if err != nil || a != src {
		return false
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dst))
	if err != nil || parent != filepath.Dir(dst) {
		return false
	}
	rel, err := filepath.Rel(a, dst)
	if err != nil {
		return !strings.EqualFold(filepath.VolumeName(src), filepath.VolumeName(dst))
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// FreezeBackup takes exclusive local ownership of a stopped, already
// initialized site. The operator must first drain producers and stop all
// ancillary writers. Protect the returned seal independently of this new,
// private archive. It contains no startup marker and cannot be served.
// An incomplete archive created by this call is removed on failure. Once its
// inventory is durable, cleanup or output failures do not remove that result.
func FreezeBackup(ctx context.Context, sourceDir, archiveDir string, c Config, limits RecoveryLimits) (out FrozenInventory, err error) {
	if err := recoveryContext(ctx); err != nil {
		return out, err
	}
	if !limits.valid() || !c.valid() || !independentPath(sourceDir, archiveDir) {
		return out, ErrInvalid
	}
	owner, err := acquire(sourceDir, c.Site)
	if err != nil {
		return out, err
	}
	defer func() {
		if owner.Close() != nil {
			out = FrozenInventory{}
			err = ErrStore
		}
	}()
	for _, name := range []string{bindingFile, sealedFile, configFile} {
		if matches(sourceDir, name, c) != nil {
			return out, ErrConflict
		}
	}
	path := filepath.Join(sourceDir, dataDir)
	if !privateDir(path) || checkRestoreFiles(sourceDir, c) != nil {
		return out, ErrStore
	}
	b, err := openDB(path, c.Site.Engine, false, true)
	if err != nil {
		return out, err
	}
	defer func() {
		if b.close() != nil {
			out = FrozenInventory{}
			err = ErrStore
		}
	}()
	if makeSite(archiveDir) != nil {
		return out, ErrConflict
	}
	complete := false
	defer func() {
		if !complete {
			out = FrozenInventory{}
			// Only this call's newly created directory is owned here. Its
			// ancestors must remain under the operator's exclusive control.
			if os.RemoveAll(archiveDir) != nil {
				err = errors.Join(err, ErrStore)
			}
		}
	}()
	if !privateDir(archiveDir) {
		return out, ErrStore
	}
	file, err := os.OpenFile(filepath.Join(archiveDir, backupLedger), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return out, ErrStore
	}
	s := &Store{config: c}
	err = b.view(func(tx transaction) error {
		if err := checkLiveFiles(tx, sourceDir, c, false); err != nil {
			return err
		}
		out, err = s.inventory(ctx, tx, limits, file)
		return err
	})
	syncErr := file.Sync()
	if file.Close() != nil || syncErr != nil || err != nil {
		if err == nil {
			err = ErrStore
		}
		return FrozenInventory{}, err
	}
	if out.Ancillary, err = copyAncillary(ctx, sourceDir, archiveDir, c.Site.Engine, limits); err != nil {
		return FrozenInventory{}, err
	}
	if present(c.Site.Source) && !present(out.Ancillary) {
		return FrozenInventory{}, ErrStore
	}
	if !out.valid(limits) || publish(archiveDir, frozenFile, out) != nil ||
		syncDirectory(filepath.Dir(archiveDir)) != nil {
		return FrozenInventory{}, ErrUncertain
	}
	complete = true
	return out, nil
}
