// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// LocalFileDigest binds the exact bytes of one regular file. Path is relative
// to the inventory root, or "." for a single-file store. The exported fields
// are also the stable JSON fields used by offline inventory consumers.
type LocalFileDigest struct {
	Path string
	Size int64
	Hash [sha256.Size]byte
}

// InspectIdleLocalFiles hashes an operator-controlled, idle local store.
// The caller must stop all writers and control the root and its ancestors;
// a live owned store may remain open. This is not a transaction or a database
// validity check. It rejects links and nonregular files, omits only the root
// transient LOCK, and returns file names in lexical order. Native bytes are
// never modified. It uses memory proportional to the number of files and
// reads each file no further than its observed size. All bytes must remain
// stable until the caller has finished verification. No secret bytes are
// returned, but inventory metadata should still be kept private.
func InspectIdleLocalFiles(root string) ([]LocalFileDigest, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return nil, errors.New("database path is not a regular file or directory")
	}
	if info.Mode().IsRegular() {
		digest, err := digestIdleFile(root)
		if err != nil {
			return nil, err
		}
		digest.Path = "."
		return []LocalFileDigest{digest}, nil
	}
	var files []LocalFileDigest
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
		digest, err := digestIdleFile(path)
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
	slices.SortFunc(files, func(a, b LocalFileDigest) int {
		return strings.Compare(a.Path, b.Path)
	})
	return files, nil
}

func digestIdleFile(path string) (digest LocalFileDigest, result error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return LocalFileDigest{}, errors.Join(errors.New("database file is not regular"), err)
	}
	file, err := os.Open(path)
	if err != nil {
		return LocalFileDigest{}, err
	}
	defer func() {
		result = errors.Join(result, file.Close())
		if result != nil {
			digest = LocalFileDigest{}
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return LocalFileDigest{}, errors.Join(errors.New("database file is not regular"), err)
	}
	hasher := sha256.New()
	size, err := io.CopyN(hasher, file, info.Size())
	if err != nil || size != info.Size() {
		return LocalFileDigest{}, errors.Join(errors.New("database file changed during hashing"), err)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) ||
		!after.Mode().IsRegular() || after.Size() != size || !after.ModTime().Equal(info.ModTime()) {
		return LocalFileDigest{}, errors.Join(errors.New("database file changed during hashing"), err)
	}
	digest.Size = size
	copy(digest.Hash[:], hasher.Sum(nil))
	return digest, nil
}
