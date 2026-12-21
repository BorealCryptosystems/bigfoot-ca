// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package poprepair contains the local backup checks used before an operator
// changes an interrupted ACME PoP order. It does not expose a network service.
package poprepair

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

// FileDigest names one file relative to a database root. The hash is over
// its exact bytes; no private data is included in diagnostics.
type FileDigest struct {
	Path string
	Size int64
	Hash [sha256.Size]byte
}

// Backup holds the verified source and copied file inventories. The database
// handles must remain open and exclusively owned by the caller throughout.
type Backup struct {
	Source      string
	Destination string
	SourceFiles []FileDigest
	Files       []FileDigest
}

// CopyStableDatabase copies an opened, idle local database to a new path.
// A changed source inventory or byte hash aborts before repair. The caller
// must independently reopen and validate the copy before permitting mutation.
func CopyStableDatabase(source, destination string) (*Backup, error) {
	if source == "" || destination == "" {
		return nil, errors.New("database backup paths are required")
	}
	source, err := filepath.Abs(source)
	if err != nil {
		return nil, err
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(source, destination) || within(source, destination) ||
		within(destination, source) {
		return nil, errors.New("database backup paths overlap")
	}
	sourceParent, err := maintenancecli.PrivateOutputParent(source)
	if err != nil {
		return nil, errors.New("database source parent is not private")
	}
	parent, err := maintenancecli.PrivateOutputParent(destination)
	if err != nil {
		return nil, errors.New("database backup parent is not private")
	}
	if _, err := os.Lstat(destination); err == nil {
		return nil, errors.New("database backup destination already exists")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	first, err := inventory(source)
	if err != nil {
		return nil, err
	}
	if err := copyInventory(source, destination, first); err != nil {
		return nil, err
	}
	if !maintenancecli.SamePrivateOutputParent(destination, parent) {
		return nil, errors.New("database backup parent changed")
	}
	if !maintenancecli.SamePrivateOutputParent(source, sourceParent) {
		return nil, errors.New("database source parent changed")
	}
	second, err := inventory(source)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(first, second) {
		return nil, errors.New("database changed while backup was copied")
	}
	copied, err := inventory(destination)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(first, copied) {
		return nil, errors.New("database backup differs from its source")
	}
	if !maintenancecli.SamePrivateOutputParent(source, sourceParent) ||
		!maintenancecli.SamePrivateOutputParent(destination, parent) {
		return nil, errors.New("database path changed during backup verification")
	}
	return &Backup{
		Source: source, Destination: destination,
		SourceFiles: first, Files: copied,
	}, nil
}

func within(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != "." && relative != ".." &&
		!strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

func inventory(root string) ([]FileDigest, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return nil, errors.New("database path is not a regular file or directory")
	}
	if info.Mode().IsRegular() {
		digest, err := digestFile(root)
		if err != nil {
			return nil, err
		}
		digest.Path = "."
		return []FileDigest{digest}, nil
	}
	var files []FileDigest
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry,
		walkErr error,
	) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 ||
			!entry.IsDir() && !entry.Type().IsRegular() {
			return fmt.Errorf("database contains a non-regular entry: %s", path)
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		// Badger keeps this zero-content OS lock open with exclusive sharing
		// on Windows. A reopened backup creates its own lock.
		if relative == "LOCK" {
			return nil
		}
		digest, err := digestFile(path)
		if err != nil {
			return err
		}
		digest.Path = relative
		files = append(files, digest)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a, b FileDigest) int {
		return strings.Compare(a.Path, b.Path)
	})
	return files, nil
}

func digestFile(path string) (FileDigest, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return FileDigest{}, errors.New("database file is not regular")
	}
	file, err := os.Open(path)
	if err != nil {
		return FileDigest{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return FileDigest{}, errors.New("database file is not regular")
	}
	hasher := sha256.New()
	size, err := io.Copy(hasher, file)
	if err != nil || size != info.Size() {
		return FileDigest{}, errors.New("database file changed during hashing")
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) ||
		!after.Mode().IsRegular() || after.Size() != size {
		return FileDigest{}, errors.New("database file changed during hashing")
	}
	var digest FileDigest
	digest.Size = size
	copy(digest.Hash[:], hasher.Sum(nil))
	return digest, nil
}

func copyInventory(source, destination string, files []FileDigest) error {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		return copyFile(source, destination, files[0])
	}
	if err := os.Mkdir(destination, 0700); err != nil {
		return err
	}
	if _, err := maintenancecli.PrivateDirectory(destination); err != nil {
		return errors.New("database backup directory is not private")
	}
	for _, entry := range files {
		from := filepath.Join(source, entry.Path)
		to := filepath.Join(destination, entry.Path)
		if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
			return err
		}
		if err := copyFile(from, to, entry); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(source, destination string, expected FileDigest) error {
	before, err := os.Lstat(source)
	if err != nil || !before.Mode().IsRegular() {
		return errors.New("database file is not regular")
	}
	from, err := os.Open(source)
	if err != nil {
		return err
	}
	defer from.Close()
	opened, err := from.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return errors.New("database source changed before copy")
	}
	to, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL,
		0600)
	if err != nil {
		return err
	}
	if !maintenancecli.PrivateOpenFile(to) {
		_ = to.Close()
		return errors.New("database backup file is not private")
	}
	hasher := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(to, hasher), from)
	syncErr := to.Sync()
	closeErr := to.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	if size != expected.Size || !bytes.Equal(hasher.Sum(nil), expected.Hash[:]) {
		return errors.New("database file changed during backup copy")
	}
	after, err := os.Lstat(source)
	if err != nil || !os.SameFile(before, after) ||
		!after.Mode().IsRegular() {
		return errors.New("database source changed during backup copy")
	}
	return nil
}
