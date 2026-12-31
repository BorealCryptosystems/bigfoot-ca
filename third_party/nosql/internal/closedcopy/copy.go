//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package closedcopy handles the file layout of closed local storage drivers.
package closedcopy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/smallstep/nosql/database"
)

type Layout struct {
	Directory   bool
	KeyRegistry bool
}

// The versioned header is 1 + 4 + name length + 4 + 8 bytes.
const schemaV1MaxName = 1024 - 17

var dataFile = regexp.MustCompile("^[0-9]{6,20}[.](sst|vlog)$")

// Run writes a deterministic physical stream and optionally makes an exclusive
// copy. A failed stream is not a usable inventory. The caller controls source
// and destination ancestors and must have stopped all writers.
func Run(ctx context.Context, path, target string, limits database.ClosedFileLimits, stream io.Writer, layout Layout) (result error) {
	if ctx == nil || stream == nil || limits.MaxFiles <= 0 || limits.MaxBytes <= 0 ||
		(limits.Encoding != database.ClosedFileLength64 && limits.Encoding != database.ClosedFileSchemaV1) ||
		limits.Encoding == database.ClosedFileSchemaV1 && len(limits.SingleFileName) > schemaV1MaxName ||
		limits.SingleFileName == "" || limits.SingleFileName == "." || limits.SingleFileName == ".." ||
		strings.ContainsAny(limits.SingleFileName, "/\\:") || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return database.ErrInvalidSnapshot
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if target != "" {
		if !filepath.IsAbs(target) || filepath.Clean(target) != target {
			return database.ErrInvalidSnapshot
		}
		relative, err := filepath.Rel(path, target)
		if err != nil {
			// Absolute paths on different Windows volumes cannot be related.
			// No rename is used: copying to an absent target is still valid.
			if filepath.VolumeName(path) == "" || filepath.VolumeName(target) == "" ||
				strings.EqualFold(filepath.VolumeName(path), filepath.VolumeName(target)) {
				return database.ErrInvalidSnapshot
			}
		} else if relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return database.ErrInvalidSnapshot
		}
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path && !(runtime.GOOS == "windows" && strings.EqualFold(path, resolved)) {
		return errors.Join(database.ErrInvalidSnapshot, err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if layout.Directory && !before.IsDir() || !layout.Directory && !before.Mode().IsRegular() {
		return database.ErrInvalidSnapshot
	}
	input, err := os.Open(path)
	if err != nil {
		return err
	}
	owned := false
	defer func() {
		result = errors.Join(result, input.Close())
		if result != nil && owned {
			result = errors.Join(result, os.RemoveAll(target))
		}
	}()
	opened, err := input.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, opened) {
		return database.ErrInvalidSnapshot
	}
	if err := sharedLock(input, layout.Directory); err != nil {
		return err
	}
	remaining := limits.MaxBytes
	if !layout.Directory {
		if err := copyFile(ctx, input, target, limits.SingleFileName, stream, &remaining, &owned, true, limits.Encoding); err != nil {
			return err
		}
	} else {
		names, err := fileNames(ctx, input, layout, limits.MaxFiles)
		if err != nil {
			return err
		}
		if target != "" {
			if err := os.Mkdir(target, 0700); err != nil {
				return err
			}
			owned = true
		}
		for _, name := range names {
			file := filepath.Join(path, name)
			prior, err := os.Lstat(file)
			if err != nil {
				return err
			}
			if !prior.Mode().IsRegular() {
				return database.ErrInvalidSnapshot
			}
			child, err := os.Open(file)
			if err != nil {
				return err
			}
			destination := ""
			if target != "" {
				destination = filepath.Join(target, name)
			}
			info, statErr := child.Stat()
			var copyErr error
			if statErr != nil {
				copyErr = statErr
			} else if !os.SameFile(prior, info) {
				copyErr = database.ErrInvalidSnapshot
			} else {
				copyErr = copyFile(ctx, child, destination, name, stream, &remaining, nil, false, limits.Encoding)
			}
			if err := errors.Join(copyErr, child.Close()); err != nil {
				return err
			}
		}
	}
	after, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(opened, after) || !opened.ModTime().Equal(after.ModTime()) {
		return database.ErrInvalidSnapshot
	}
	return ctx.Err()
}

func fileNames(ctx context.Context, file *os.File, layout Layout, limit int) ([]string, error) {
	var names []string
	var manifest, logs bool
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := file.ReadDir(64)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.Type().IsRegular() || len(names) >= limit {
				return nil, database.ErrInvalidSnapshot
			}
			switch {
			case name == "MANIFEST":
				manifest = true
			case name == "KEYREGISTRY" && layout.KeyRegistry:
			case dataFile.MatchString(name):
				logs = logs || strings.HasSuffix(name, ".vlog")
			default:
				// Reject active lock files and unfinished native maintenance files.
				return nil, database.ErrInvalidSnapshot
			}
			names = append(names, name)
		}
	}
	if !manifest || !logs {
		return nil, database.ErrInvalidSnapshot
	}
	slices.Sort(names)
	return names, nil
}

type contextReader struct {
	context context.Context
	reader  io.Reader
}

func (reader contextReader) Read(data []byte) (int, error) {
	if err := reader.context.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(data)
}

func copyFile(ctx context.Context, input *os.File, target, name string, stream io.Writer, remaining *int64, owned *bool, nonempty bool, encoding database.ClosedFileEncoding) (result error) {
	before, err := input.Stat()
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > *remaining || nonempty && before.Size() == 0 {
		return database.ErrInvalidSnapshot
	}
	*remaining -= before.Size()
	parts := [][]byte{
		binary.BigEndian.AppendUint64(nil, uint64(len(name))),
		[]byte(name),
		binary.BigEndian.AppendUint64(nil, uint64(before.Size())),
	}
	if encoding == database.ClosedFileSchemaV1 {
		if len(name) > schemaV1MaxName {
			return database.ErrInvalidSnapshot
		}
		parts = [][]byte{
			{1},
			binary.BigEndian.AppendUint32(nil, uint32(len(name))),
			[]byte(name),
			binary.BigEndian.AppendUint32(nil, 8),
			binary.BigEndian.AppendUint64(nil, uint64(before.Size())),
		}
	}
	for _, part := range parts {
		written, err := stream.Write(part)
		if err != nil {
			return err
		}
		if written != len(part) {
			return io.ErrShortWrite
		}
	}
	destination := stream
	if target != "" {
		output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if owned != nil {
			*owned = true
		}
		defer func() {
			syncErr := output.Sync()
			result = errors.Join(result, syncErr, output.Close())
		}()
		destination = io.MultiWriter(stream, output)
	}
	if _, err := io.CopyN(destination, contextReader{context: ctx, reader: input}, before.Size()); err != nil {
		return err
	}
	after, err := input.Stat()
	if err != nil {
		return err
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return database.ErrInvalidSnapshot
	}
	return ctx.Err()
}
