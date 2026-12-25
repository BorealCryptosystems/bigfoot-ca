// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// The auxiliary store is not a registry and may contain sensitive ACME
// records. Preserve its physical files exactly. No driver opens those files
// during backup or restore. Its writers must be stopped externally.
func copyAncillary(ctx context.Context, src, dst string, engine Engine, l RecoveryLimits) (Digest, error) {
	root := filepath.Join(src, backupAux)
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return Digest{}, nil
	}
	if err != nil || engine == Bolt && !info.Mode().IsRegular() || engine != Bolt && !info.IsDir() {
		return Digest{}, ErrStore
	}
	var target string
	if dst != "" {
		target = filepath.Join(dst, backupAux)
	}
	names := []string{backupAux}
	if engine != Bolt {
		dir, err := os.Open(root)
		if err != nil {
			return Digest{}, ErrStore
		}
		names = nil
		for {
			page, err := dir.Readdirnames(64)
			if err == io.EOF {
				break
			}
			if err != nil || len(page) > l.MaxFiles-len(names) {
				dir.Close()
				return Digest{}, ErrStore
			}
			names = append(names, page...)
		}
		if dir.Close() != nil || !slices.Contains(names, "MANIFEST") ||
			target != "" && makeSite(target) != nil {
			return Digest{}, ErrStore
		}
		slices.Sort(names)
	}
	h := sha256.New()
	remaining := l.MaxBytes
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return Digest{}, err
		}
		from, to := root, target
		if engine != Bolt {
			if name != "MANIFEST" && !(engine == BadgerV2 && name == "KEYREGISTRY") &&
				!strings.HasSuffix(name, ".vlog") && !strings.HasSuffix(name, ".sst") {
				return Digest{}, ErrStore
			}
			from = filepath.Join(root, name)
			if target != "" {
				to = filepath.Join(target, name)
			}
		}
		st, err := os.Lstat(from)
		if err != nil || !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > remaining {
			return Digest{}, ErrStore
		}
		remaining -= st.Size()
		h.Write(encode([]byte(name), number(uint64(st.Size()))))
		if err = backupCopyFile(ctx, from, to, st, h); err != nil {
			return Digest{}, err
		}
	}
	if target != "" && engine != Bolt && syncDirectory(target) != nil {
		return Digest{}, ErrStore
	}
	return Digest(h.Sum(nil)), nil
}

func backupCopyFile(ctx context.Context, from, to string, expected os.FileInfo, h io.Writer) (out error) {
	input, err := os.Open(from)
	if err != nil {
		return ErrStore
	}
	defer func() {
		if input.Close() != nil {
			out = ErrStore
		}
	}()
	st, err := input.Stat()
	if err != nil || !os.SameFile(st, expected) || st.Size() != expected.Size() {
		return ErrStore
	}
	if to != "" {
		file, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return ErrStore
		}
		defer func() {
			syncErr := file.Sync()
			if file.Close() != nil || syncErr != nil {
				out = ErrStore
			}
		}()
		h = io.MultiWriter(h, file)
	}
	for left := expected.Size(); left > 0; {
		if err = ctx.Err(); err != nil {
			return err
		}
		size := min(left, int64(maxDER))
		if _, err = io.CopyN(h, input, size); err != nil {
			return ErrStore
		}
		left -= size
	}
	after, err := os.Lstat(from)
	if err != nil || !os.SameFile(st, after) || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return ErrStore
	}
	return nil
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
	} else if syncDirectory(filepath.Dir(targetDir)) != nil || publish(targetDir, restoreIntentFile, i) != nil {
		return ErrUncertain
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
			out = ErrStore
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
			out = ErrStore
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
	if os.Rename(filepath.Join(staging, name), dst) != nil || syncDirectory(target) != nil {
		return ErrUncertain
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
			out = ErrStore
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
		if db.close() != nil || syncDirectory(path) != nil {
			out = ErrStore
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
