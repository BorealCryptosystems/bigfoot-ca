// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// The auxiliary store is not a registry and may contain sensitive ACME
// records. Preserve its physical files exactly. No driver opens those files
// during backup or restore. Its writers must be stopped externally.
func copyAncillary(ctx context.Context, src, dst string, engine Engine, l RecoveryLimits) (Digest, error) {
	root := filepath.Join(src, backupAux)
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return Digest{}, nil
	} else if err != nil {
		return Digest{}, errors.Join(ErrStore, err)
	}
	var target string
	if dst != "" {
		target = filepath.Join(dst, backupAux)
	}
	h := sha256.New()
	if err := nosql.CopyClosedFiles(ctx, string(engine), root, target, database.ClosedFileLimits{
		MaxFiles:       l.MaxFiles,
		MaxBytes:       l.MaxBytes,
		SingleFileName: backupAux,
		Encoding:       database.ClosedFileSchemaV1,
	}, h); err != nil {
		return Digest{}, errors.Join(ErrStore, err)
	}
	if target != "" {
		info, err := os.Lstat(target)
		if err != nil {
			return Digest{}, errors.Join(ErrStore, err)
		}
		if info.IsDir() {
			if !privateDir(target) {
				return Digest{}, ErrStore
			}
			if err := syncDirectory(target); err != nil {
				return Digest{}, errors.Join(ErrStore, err)
			}
		}
	}
	return Digest(h.Sum(nil)), nil
}

// BeginRestore installs an authenticated archive onto an unused, isolated
// target. The persistent hold precedes installation. An interrupted copy
// can be restaged under its original attempt, never a new identity.
func BeginRestore(ctx context.Context, archiveDir, targetDir string, frozen FrozenInventory, attempt uuid.UUID, limits RecoveryLimits) (out error) {
	if err := recoveryContext(ctx); err != nil {
		return err
	}
	if !validID(attempt) || !limits.valid() || !independentPath(archiveDir, targetDir) ||
		!privateDir(archiveDir) || !frozen.valid(limits) {
		return ErrInvalid
	}
	wire, err := metadata[FrozenInventory](archiveDir, frozenFile)
	if err != nil || wire.Digest() != frozen.Digest() {
		return ErrConflict
	}
	i := restoreIntent{Attempt: attempt, Config: wire.Config, Limits: limits, Inventory: wire.Digest()}
	if err = makeSite(targetDir); err != nil {
		if !errors.Is(err, os.ErrExist) || !privateDir(targetDir) {
			return ErrConflict
		}
		current, err := restoreIntentAt(targetDir, attempt)
		if err != nil || current != i {
			return ErrConflict
		}
	} else {
		if err := syncDirectory(filepath.Dir(targetDir)); err != nil {
			return uncertainSite("restore target directory sync", err)
		}
		if err := publish(targetDir, restoreIntentFile, i); err != nil {
			return fmt.Errorf("%w: restore intent publication: %w", ErrUncertain, err)
		}
	}
	if sameOrPublish(targetDir, intentFile, i.Config.Site) != nil {
		return ErrConflict
	}
	owner, err := acquire(targetDir, i.Config.Site)
	if err != nil {
		return err
	}
	defer func() {
		if owner.Close() != nil {
			out = errors.Join(out, fmt.Errorf("%w: restore owner close", ErrStore))
		}
	}()
	if err = matches(targetDir, restoreInstalledFile, i.Config); err == nil {
		state, err := inspectRestoration(targetDir, i)
		if err != nil {
			return err
		}
		if state.Phase == RestoreSuspended {
			return verifyInstalled(ctx, targetDir, wire, limits)
		}
		return nil
	}
	if err != ErrMissing {
		return err
	}
	if err = sameOrPublish(targetDir, frozenFile, wire); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(targetDir, ".restore-")
	if err != nil {
		return ErrStore
	}
	defer func() {
		if os.RemoveAll(staging) != nil {
			out = errors.Join(out, fmt.Errorf("%w: restore staging cleanup", ErrStore))
		}
	}()
	dbPath := filepath.Join(staging, dataDir)
	if makeSite(dbPath) != nil {
		return ErrStore
	}
	if err = loadBackup(ctx, archiveDir, dbPath, wire, limits); err != nil {
		return err
	}
	extra, err := copyAncillary(ctx, archiveDir, staging, i.Config.Site.Engine, limits)
	if err != nil || extra != wire.Ancillary {
		return ErrStore
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if present(extra) {
		if err = installPart(staging, targetDir, backupAux); err != nil {
			return err
		}
	}
	if err = installPart(staging, targetDir, dataDir); err != nil {
		return err
	}
	if err = verifyInstalled(ctx, targetDir, wire, limits); err != nil {
		return err
	}
	return publish(targetDir, restoreInstalledFile, i.Config)
}

func installPart(staging, target, name string) error {
	dst := filepath.Join(target, name)
	if _, err := os.Lstat(dst); err == nil {
		// Lost acknowledgement after a prior rename. verifyInstalled must
		// compare the entire installed image before recording completion.
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrStore
	}
	source := filepath.Join(staging, name)
	info, err := os.Lstat(source)
	if err != nil {
		return uncertainSite("restore source inspection", err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return uncertainSite("restore source type", ErrStore)
	}
	// Protect both directory and single-file stores with the same bounded
	// Windows move. Only an explicitly refused rename may be retried; no
	// transaction, archive reconstruction or PKI operation is repeated.
	if err := installSite(source, dst); err != nil {
		return err
	}
	if err := syncDirectory(target); err != nil {
		return uncertainSite("restore installation directory sync", err)
	}
	return nil
}

func loadBackup(ctx context.Context, dir, path string, f FrozenInventory, l RecoveryLimits) (out error) {
	name := filepath.Join(dir, backupLedger)
	st, err := os.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > l.MaxBytes {
		return ErrStore
	}
	file, err := os.Open(name)
	if err != nil {
		return ErrStore
	}
	defer func() {
		if file.Close() != nil {
			out = errors.Join(out, fmt.Errorf("%w: restore archive close", ErrStore))
		}
	}()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return ErrStore
	}
	db, err := openDB(path, f.Config.Site.Engine, true, false)
	if err != nil {
		return err
	}
	defer func() {
		if db.close() != nil {
			out = errors.Join(out, fmt.Errorf("%w: restore database close", ErrStore))
		}
		if syncDirectory(path) != nil {
			out = errors.Join(out, fmt.Errorf("%w: restore staging sync", ErrStore))
		}
	}()
	h := sha256.New()
	input := io.TeeReader(io.LimitReader(file, st.Size()), h)
	var previous []byte
	var consumed int64
	for n := 0; n < f.Rows; n++ {
		if err = ctx.Err(); err != nil {
			return err
		}
		var lengths [8]byte
		if _, err = io.ReadFull(input, lengths[:]); err != nil {
			return ErrStore
		}
		nk, nv := binary.BigEndian.Uint32(lengths[:4]), binary.BigEndian.Uint32(lengths[4:])
		if nk == 0 || nk > maxIndexKey || nv > maxRecord || int64(8+nk+nv) > st.Size()-consumed {
			return ErrStore
		}
		consumed += int64(8 + nk + nv)
		k, v := make([]byte, nk), make([]byte, nv)
		if _, err = io.ReadFull(input, k); err != nil || bytes.Compare(previous, k) >= 0 {
			return ErrStore
		}
		if _, err = io.ReadFull(input, v); err != nil {
			return ErrStore
		}
		if err = db.update(func(tx transaction) error { return tx.set(k, v) }); err != nil {
			return ErrStore
		}
		previous = k
	}
	if consumed != st.Size() || Digest(h.Sum(nil)) != f.Ledger {
		return ErrStore
	}
	return nil
}

func verifyInstalled(ctx context.Context, dir string, f FrozenInventory, l RecoveryLimits) error {
	path := filepath.Join(dir, dataDir)
	if !privateDir(path) {
		return ErrStore
	}
	db, err := openDB(path, f.Config.Site.Engine, false, true)
	if err != nil {
		return err
	}
	s := Store{config: f.Config}
	var actual FrozenInventory
	err = db.view(func(tx transaction) error {
		actual, err = s.inventory(ctx, tx, l, io.Discard)
		return err
	})
	if db.close() != nil || err != nil {
		return ErrStore
	}
	actual.Ancillary, err = copyAncillary(ctx, dir, "", f.Config.Site.Engine, l)
	if err != nil || actual.Digest() != f.Digest() {
		return ErrStore
	}
	return nil
}
