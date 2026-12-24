// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package maintenancecli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

// ReadOwnerOnlyFile reads a bounded regular configuration from the descriptor
// whose identity and owner-only mode were verified. The absolute path must
// contain no symbolic link or Windows reparse point. On Windows, filesystem
// ACL ownership is checked on the opened descriptor.
func ReadOwnerOnlyFile(path string, limit int) ([]byte, error) {
	if limit < 0 || !plainAbsolutePath(path) {
		return nil, errors.New("configuration path must be absolute without symbolic links")
	}
	before, err := os.Lstat(path)
	if err != nil || !ownerOnlyRegular(before) {
		return nil, errors.New("configuration must be a regular owner-only file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open configuration")
	}
	opened, statErr := f.Stat()
	if statErr != nil || !ownerOnlyRegular(opened) ||
		!os.SameFile(before, opened) || !ownerOnlyOpenFile(f) {
		_ = f.Close()
		return nil, errors.New("configuration changed before reading")
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(raw) > limit {
		return nil, errors.New("configuration cannot be read within its size bound")
	}
	after, err := os.Lstat(path)
	if err != nil || !ownerOnlyRegular(after) ||
		!os.SameFile(opened, after) || !plainAbsolutePath(path) {
		return nil, errors.New("configuration changed while reading")
	}
	return raw, nil
}

// LoadOwnerOnlyCAConfig parses the bytes read from the verified file without
// reopening its path. The parser retains the source filename; callers must
// apply each configuration field's own relative-path semantics.
func LoadOwnerOnlyCAConfig(path string) (*config.Config, error) {
	raw, err := ReadOwnerOnlyFile(path, config.MaxConfigurationFileSize)
	if err != nil {
		return nil, err
	}
	cfg, err := config.ParseConfigurationBytes(raw, path)
	if err != nil {
		return nil, errors.New("cannot parse CA configuration")
	}
	if err := cfg.CheckRecoverySuspension(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func ownerOnlyRegular(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() &&
		(runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0)
}

// PrivateDirectory verifies a directory and its opened handle before returning
// its identity. Callers must still account for replacement of writable ancestors.
func PrivateDirectory(path string) (os.FileInfo, error) {
	if !plainAbsolutePath(path) {
		return nil, errors.New("directory path must be absolute without symbolic links")
	}
	before, err := os.Lstat(path)
	if err != nil || !ownerOnlyDirectory(before) {
		return nil, errors.New("directory must be owner-only")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open private directory")
	}
	opened, statErr := f.Stat()
	valid := statErr == nil && ownerOnlyDirectory(opened) &&
		os.SameFile(before, opened) && ownerOnlyOpenFile(f)
	closeErr := f.Close()
	if !valid || closeErr != nil {
		return nil, errors.New("directory changed before verification")
	}
	after, err := os.Lstat(path)
	if err != nil || !ownerOnlyDirectory(after) ||
		!os.SameFile(opened, after) || !plainAbsolutePath(path) {
		return nil, errors.New("directory changed during verification")
	}
	return opened, nil
}

// PrivateOutputParent verifies the containing directory of a new output path.
// The caller must still create the leaf exclusively and recheck the parent.
func PrivateOutputParent(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("output path must be absolute")
	}
	return PrivateDirectory(filepath.Dir(path))
}

// SamePrivateOutputParent checks that the parent retained its prior identity.
func SamePrivateOutputParent(path string, before os.FileInfo) bool {
	after, err := PrivateOutputParent(path)
	return err == nil && before != nil && os.SameFile(before, after)
}

// PrivateOpenFile validates an output file's mode, owner and descriptor ACL.
func PrivateOpenFile(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	return err == nil && ownerOnlyRegular(info) && ownerOnlyOpenFile(f)
}

func ownerOnlyDirectory(info os.FileInfo) bool {
	return info != nil && info.IsDir() &&
		(runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0)
}

func plainAbsolutePath(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(path), filepath.Clean(resolved))
	}
	return filepath.Clean(path) == filepath.Clean(resolved)
}
