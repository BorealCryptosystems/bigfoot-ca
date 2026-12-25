// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

var sourceFileName = regexp.MustCompile("^[0-9]{6,20}[.](sst|vlog)$")

func sourceOutside(src, work string) bool {
	relative, err := filepath.Rel(src, work)
	return err == nil && (relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

// SourceSeal fingerprints all of a closed store's physical files in name
// order. The operator freezes the original before taking the copy, verifies
// this seal independently, and retains both until the migration is accepted.
// For a witness use registry.Bolt. No file is opened for writing.
func SourceSeal(path string, engine registry.Engine, limits SourceLimits) (registry.Digest, error) {
	return copySealed(path, engine, limits, "")
}

func copySealed(path string, engine registry.Engine, limits SourceLimits, target string) (out registry.Digest, err error) {
	if !limits.valid() || !filepath.IsAbs(path) || path != filepath.Clean(path) ||
		engine != registry.Bolt && engine != registry.BadgerV1 && engine != registry.BadgerV2 {
		return out, errSource
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path && !(runtime.GOOS == "windows" && strings.EqualFold(path, resolved)) {
		return out, errSource
	}
	stat, err := os.Lstat(path)
	dir := engine != registry.Bolt
	if err != nil || dir && !stat.IsDir() || !dir && !stat.Mode().IsRegular() {
		return out, errSource
	}
	f, err := os.Open(path)
	if err != nil {
		return out, errSource
	}
	defer func() {
		if f.Close() != nil {
			out = registry.Digest{}
			err = errSource
		}
	}()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(stat, opened) || sourceSharedLock(f, dir) != nil {
		return out, errSource
	}
	h := sha256.New()
	sourceField(h, []byte("bigfoot-frozen-source/v1"))
	sourceField(h, []byte(engine))
	remaining := int64(limits.MaxBytes)
	if !dir {
		if err := copySourceFile(f, target, "authority.db", h, &remaining); err != nil {
			return out, errSource
		}
	} else {
		names, err := sourceNames(f, engine, limits.MaxFiles)
		if err != nil || target != "" && os.Mkdir(target, 0700) != nil {
			return out, errSource
		}
		for _, name := range names {
			file := filepath.Join(path, name)
			before, err := os.Lstat(file)
			if err != nil || !before.Mode().IsRegular() {
				return out, errSource
			}
			input, err := os.Open(file)
			if err != nil {
				return out, errSource
			}
			dest := ""
			if target != "" {
				dest = filepath.Join(target, name)
			}
			info, err := input.Stat()
			invalid := err != nil || !os.SameFile(info, before) || copySourceFile(input, dest, name, h, &remaining) != nil
			if input.Close() != nil || invalid {
				return out, errSource
			}
		}
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, after) || !opened.ModTime().Equal(after.ModTime()) {
		return out, errSource
	}
	return registry.Digest(h.Sum(nil)), nil
}

func sourceNames(f *os.File, engine registry.Engine, limit int) ([]string, error) {
	var names []string
	var manifest, logs bool
	for {
		entries, err := f.ReadDir(64)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errSource
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.Type().IsRegular() || len(names) >= limit {
				return nil, errSource
			}
			switch {
			case name == "MANIFEST":
				manifest = true
			case name == "KEYREGISTRY" && engine == registry.BadgerV2:
			case sourceFileName.MatchString(name):
				logs = logs || strings.HasSuffix(name, ".vlog")
			default:
				// Includes active lock files, unfinished manifest rewrites
				// and an unexpected second database or value-log directory.
				return nil, errSource
			}
			names = append(names, name)
		}
	}
	if !manifest || !logs {
		return nil, errSource
	}
	slices.Sort(names)
	return names, nil
}

func copySourceFile(f *os.File, path, name string, h hash.Hash, remaining *int64) error {
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > *remaining ||
		name == "authority.db" && before.Size() == 0 {
		return errSource
	}
	*remaining -= before.Size()
	sourceField(h, []byte(name))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(before.Size())))
	var dst io.Writer = h
	var tmp *os.File
	if path != "" {
		tmp, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return errSource
		}
		dst = io.MultiWriter(h, tmp)
	}
	_, err = io.CopyN(dst, f, before.Size())
	if tmp != nil && tmp.Close() != nil || err != nil {
		return errSource
	}
	after, err := f.Stat()
	if err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return errSource
	}
	return nil
}
