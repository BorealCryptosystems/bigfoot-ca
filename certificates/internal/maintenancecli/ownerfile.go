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
// ACL ownership remains an operator responsibility.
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
// reopening its path. Relative paths retain the original configuration base.
func LoadOwnerOnlyCAConfig(path string) (*config.Config, error) {
	raw, err := ReadOwnerOnlyFile(path, config.MaxConfigurationFileSize)
	if err != nil {
		return nil, err
	}
	cfg, err := config.ParseConfigurationBytes(raw, path)
	if err != nil {
		return nil, errors.New("cannot parse CA configuration")
	}
	return cfg, nil
}

func ownerOnlyRegular(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() &&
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
