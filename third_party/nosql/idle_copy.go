// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// LocalCopyProtection supplies the trusted caller's platform permission and
// ancestor identity checks. All checks are required. Directory validates a
// newly created directory; File borrows an opened output descriptor solely
// to validate permissions (it must not close or mutate it). Paths verifies
// the source and destination ancestors before and after copying. No native
// database handle is passed to the caller.
type LocalCopyProtection struct {
	Directory func(string) error
	File      func(*os.File) bool
	Paths     func() error
}

// CopyIdleLocalFiles copies the exact inventory of an owned, idle local store
// to an absent target and compares both inventories again. It follows the
// same operator-controlled-tree contract as InspectIdleLocalFiles; it does
// not open, lock, replay, or validate a database. The caller must reopen the
// copy through its selected driver before allowing a repair. Failed copies
// are removed only when their root still has the identity created by this
// call. Cleanup errors are joined to the cause; a replaced root is untouched.
// Files are synced and closed, but this is not an atomic publication protocol.
func CopyIdleLocalFiles(source, target string, protection LocalCopyProtection) (files []LocalFileDigest, result error) {
	if protection.Directory == nil || protection.File == nil || protection.Paths == nil ||
		!filepath.IsAbs(source) || !filepath.IsAbs(target) ||
		filepath.Clean(source) != source || filepath.Clean(target) != target ||
		strings.EqualFold(source, target) || idlePathWithin(source, target) || idlePathWithin(target, source) {
		return nil, errors.New("invalid idle store copy paths or protection")
	}
	if err := protection.Paths(); err != nil {
		return nil, err
	}
	first, err := InspectIdleLocalFiles(source)
	if err != nil {
		return nil, err
	}
	var owned os.FileInfo
	defer func() {
		if result == nil || owned == nil {
			return
		}
		current, err := os.Lstat(target)
		if err != nil || !os.SameFile(owned, current) {
			result = errors.Join(result, errors.New("backup root changed before cleanup"), err)
			return
		}
		result = errors.Join(result, os.RemoveAll(target))
	}()
	if err := copyIdleInventory(source, target, first, protection, &owned); err != nil {
		return nil, err
	}
	if err := protection.Paths(); err != nil {
		return nil, err
	}
	second, err := InspectIdleLocalFiles(source)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(first, second) {
		return nil, errors.New("database changed while backup was copied")
	}
	copied, err := InspectIdleLocalFiles(target)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(first, copied) {
		return nil, errors.New("database backup differs from its source")
	}
	if err := protection.Paths(); err != nil {
		return nil, err
	}
	return first, nil
}

func idlePathWithin(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != "." && relative != ".." &&
		!strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

func copyIdleInventory(source, target string, files []LocalFileDigest, protection LocalCopyProtection, owned *os.FileInfo) error {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		if len(files) != 1 || files[0].Path != "." {
			return errors.New("database layout changed before copy")
		}
		return copyIdleFile(source, target, files[0], protection.File, owned)
	}
	if !info.IsDir() {
		return errors.New("database layout changed before copy")
	}
	if err := os.Mkdir(target, 0700); err != nil {
		return err
	}
	directory, err := os.Open(target)
	if err != nil {
		return err
	}
	// Capture the identity from the open handle. Windows Lstat metadata may
	// defer loading the file ID until a later SameFile call, after a rename.
	*owned, err = directory.Stat()
	if err := errors.Join(err, directory.Close()); err != nil {
		return err
	}
	if err := protection.Directory(target); err != nil {
		return err
	}
	for _, entry := range files {
		if !filepath.IsLocal(entry.Path) || entry.Path == "." {
			return errors.New("invalid relative inventory path")
		}
		from, to := filepath.Join(source, entry.Path), filepath.Join(target, entry.Path)
		if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
			return err
		}
		if err := protection.Directory(filepath.Dir(to)); err != nil {
			return err
		}
		if err := copyIdleFile(from, to, entry, protection.File, nil); err != nil {
			return err
		}
	}
	return nil
}

func copyIdleFile(source, target string, expected LocalFileDigest, protect func(*os.File) bool, owned *os.FileInfo) (result error) {
	before, err := os.Lstat(source)
	if err != nil || !before.Mode().IsRegular() || before.Size() != expected.Size {
		return errors.Join(errors.New("database file changed before copy"), err)
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, input.Close()) }()
	opened, err := input.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() != expected.Size {
		return errors.Join(errors.New("database source changed before copy"), err)
	}
	output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() {
		syncErr := output.Sync()
		result = errors.Join(result, syncErr, output.Close())
	}()
	if owned != nil {
		*owned, err = output.Stat()
		if err != nil {
			return err
		}
	}
	if !protect(output) {
		return errors.New("database backup file is not private")
	}
	h := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(output, h), input, expected.Size); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), expected.Hash[:]) {
		return errors.New("database file changed during backup copy")
	}
	after, err := os.Lstat(source)
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() ||
		after.Size() != expected.Size || !after.ModTime().Equal(opened.ModTime()) {
		return errors.Join(errors.New("database source changed during backup copy"), err)
	}
	return nil
}
