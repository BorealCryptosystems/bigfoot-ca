//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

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

// RestoreBackup installs one complete, authenticated frozen image in a new
// private directory. latestSeal must come from the independently protected
// inventory of the last coherent freeze, never be inferred from the archive.
// The operator must stop all writers, retain the original, and restore every
// participating store from that same freeze before starting the service.
// This operation preserves identities, serials, results and uncertainty. It
// does not reconstruct later facts, contact a signer, or resume a prior attempt.
// On failure its incomplete target is removed where filesystem access permits.
// A nonzero returned Config identifies a completed installation even when
// closing or cleanup subsequently reports an error; observe it, do not repeat.
func RestoreBackup(ctx context.Context, archiveDir, targetDir string, frozen FrozenInventory, latestSeal Digest, limits RecoveryLimits) (result Config, out error) {
	if err := recoveryContext(ctx); err != nil {
		return Config{}, err
	}
	if !limits.valid() || !independentPath(archiveDir, targetDir) ||
		!privateDir(archiveDir) || !frozen.valid(limits) || !present(latestSeal) {
		return Config{}, ErrInvalid
	}
	if frozen.Digest() != latestSeal {
		return Config{}, ErrConflict
	}
	wire, err := metadata[FrozenInventory](archiveDir, frozenFile)
	if err != nil || wire.Digest() != latestSeal {
		return Config{}, ErrConflict
	}
	if _, err = nosql.DriverScope(string(wire.Config.Site.Engine)); err != nil {
		return Config{}, err
	}
	if err = makeSite(targetDir); err != nil {
		if errors.Is(err, os.ErrExist) {
			return Config{}, ErrConflict
		}
		return Config{}, uncertainSite("restore target creation", err)
	}
	created, err := os.Lstat(targetDir)
	if err != nil {
		return Config{}, errors.Join(ErrStore, err)
	}
	complete := false
	defer func() {
		if complete {
			return
		}
		current, err := os.Lstat(targetDir)
		if err != nil || !os.SameFile(created, current) {
			out = errors.Join(out, fmt.Errorf("%w: restore target identity changed during cleanup", ErrStore))
			return
		}
		if err := os.RemoveAll(targetDir); err != nil {
			out = errors.Join(out, fmt.Errorf("%w: incomplete restore target cleanup", ErrStore))
		}
	}()
	if err := syncDirectory(filepath.Dir(targetDir)); err != nil {
		return Config{}, uncertainSite("restore target directory sync", err)
	}
	if err := publish(targetDir, intentFile, wire.Config.Site); err != nil {
		return Config{}, err
	}
	owner, err := acquire(targetDir, wire.Config.Site)
	if err != nil {
		return Config{}, err
	}
	defer func() {
		if err := owner.Close(); err != nil {
			out = errors.Join(out, fmt.Errorf("%w: restore owner close", ErrStore))
		}
	}()
	staging, err := os.MkdirTemp(targetDir, ".restore-")
	if err != nil {
		return Config{}, ErrStore
	}
	defer func() {
		if err := os.RemoveAll(staging); err != nil {
			out = errors.Join(out, fmt.Errorf("%w: restore staging cleanup", ErrStore))
		}
	}()
	dbPath := filepath.Join(staging, dataDir)
	if err := makeSite(dbPath); err != nil {
		return Config{}, ErrStore
	}
	if err := loadBackup(ctx, archiveDir, dbPath, wire, limits); err != nil {
		return Config{}, err
	}
	extra, err := copyAncillary(ctx, archiveDir, staging, wire.Config.Site.Engine, limits)
	if err != nil || extra != wire.Ancillary {
		return Config{}, errors.Join(ErrStore, err)
	}
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	if present(extra) {
		if err := installPart(staging, targetDir, backupAux); err != nil {
			return Config{}, err
		}
	}
	if err := installPart(staging, targetDir, dataDir); err != nil {
		return Config{}, err
	}
	if err := verifyInstalled(ctx, targetDir, wire, limits); err != nil {
		return Config{}, err
	}
	if err := rejectRestoredReservations(ctx, targetDir, wire); err != nil {
		return Config{}, err
	}
	for _, name := range []string{bindingFile, sealedFile, configFile} {
		if err := ctx.Err(); err != nil {
			return Config{}, err
		}
		if err := publish(targetDir, name, wire.Config); err != nil {
			return Config{}, err
		}
	}
	complete = true
	return wire.Config, nil
}

func installPart(staging, target, name string) error {
	dst := filepath.Join(target, name)
	if _, err := os.Lstat(dst); err == nil {
		// An existing part belongs to another installation; never overwrite it.
		return ErrConflict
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
	closeErr := db.close()
	if closeErr != nil || err != nil {
		return errors.Join(ErrStore, err, closeErr)
	}
	actual.Ancillary, err = copyAncillary(ctx, dir, "", f.Config.Site.Engine, l)
	if err != nil || actual.Digest() != f.Digest() {
		return errors.Join(ErrStore, err)
	}
	return nil
}
