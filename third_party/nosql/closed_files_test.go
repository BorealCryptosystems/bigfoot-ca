// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// This is an I/O fault injector, not a replacement for the real storage engine.
type cutFileStream struct {
	remaining int
	failure   error
}

func (writer *cutFileStream) Write(data []byte) (int, error) {
	if len(data) > writer.remaining {
		count := writer.remaining
		writer.remaining = 0
		return count, writer.failure
	}
	writer.remaining -= len(data)
	return len(data), nil
}

func TestClosedStoreCopy(t *testing.T) {
	for _, driver := range []string{nosql.BBoltDriver, nosql.BadgerV1Driver, nosql.BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			parent := t.TempDir()
			source := filepath.Join(parent, "source")
			target := filepath.Join(parent, "copy")
			limits := database.ClosedFileLimits{
				MaxFiles:       32,
				MaxBytes:       32 << 20,
				SingleFileName: "authority.db",
			}
			store, err := nosql.New(driver, source, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
			if errors.Is(err, database.ErrOpNotSupported) {
				err := nosql.CopyClosedFiles(t.Context(), driver, source, target, limits, io.Discard)
				if !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatal("omitted driver accepted copy")
				}
				entries, err := os.ReadDir(parent)
				if err != nil || len(entries) != 0 {
					t.Fatal("omitted driver touched disk")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			table := []byte("records")
			if err := store.CreateTable(table); err != nil {
				t.Fatal(errors.Join(err, store.Close()))
			}
			err = store.Set(table, []byte("key"), bytes.Repeat([]byte{42}, 4096))
			if err := errors.Join(err, store.Close()); err != nil {
				t.Fatal(err)
			}
			before := flatFiles(t, parent)
			var stream bytes.Buffer
			if err := nosql.CopyClosedFiles(t.Context(), driver, source, target, limits, &stream); err != nil {
				t.Fatal(err)
			}
			copied, err := nosql.ReadPrivateSnapshot(t.Context(), driver, target, database.SnapshotLimits{
				MaxRows:  2,
				MaxBytes: 8192,
			})
			if err != nil || !bytes.Equal(copied["records"]["key"], bytes.Repeat([]byte{42}, 4096)) {
				t.Fatal("copy cannot be read with the real driver", err)
			}
			// Decode the public framing independently and compare each copied file.
			framed := bytes.NewReader(stream.Bytes())
			var previous string
			for framed.Len() != 0 {
				var length uint64
				if err := binary.Read(framed, binary.BigEndian, &length); err != nil || length > 255 {
					t.Fatal("invalid name framing")
				}
				name := make([]byte, length)
				if _, err := io.ReadFull(framed, name); err != nil {
					t.Fatal(err)
				}
				if string(name) <= previous {
					t.Fatal("physical stream is not strictly ordered")
				}
				previous = string(name)
				var size uint64
				if err := binary.Read(framed, binary.BigEndian, &size); err != nil || size > uint64(limits.MaxBytes) {
					t.Fatal("invalid content framing")
				}
				content := make([]byte, size)
				if _, err := io.ReadFull(framed, content); err != nil {
					t.Fatal(err)
				}
				file := filepath.Join(target, string(name))
				if driver == nosql.BBoltDriver {
					if string(name) != limits.SingleFileName {
						t.Fatal("single-file label differs")
					}
					file = target
				}
				actual, err := os.ReadFile(file)
				if err != nil || !bytes.Equal(actual, content) {
					t.Fatal("framed content differs from copied file", err)
				}
			}
			targetBefore := flatFiles(t, parent)
			if err := nosql.CopyClosedFiles(t.Context(), driver, source, target, limits, io.Discard); err == nil {
				t.Fatal("existing destination overwritten")
			}
			if !reflect.DeepEqual(targetBefore, flatFiles(t, parent)) {
				t.Fatal("existing destination modified on refusal")
			}
			failure := errors.New("synthetic stream interruption")
			interrupted := filepath.Join(parent, "interrupted")
			err = nosql.CopyClosedFiles(t.Context(), driver, source, interrupted, limits, &cutFileStream{
				remaining: 64,
				failure:   failure,
			})
			if !errors.Is(err, failure) {
				t.Fatal("stream error was lost", err)
			}
			if _, err := os.Lstat(interrupted); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("incomplete copy was not cleaned")
			}
			for _, bad := range []database.ClosedFileLimits{
				{MaxFiles: 32, MaxBytes: 1, SingleFileName: "authority.db"},
				{MaxFiles: 0, MaxBytes: 32 << 20, SingleFileName: "authority.db"},
				{MaxFiles: 32, MaxBytes: 32 << 20, SingleFileName: "../outside"},
			} {
				if err := nosql.CopyClosedFiles(t.Context(), driver, source, interrupted, bad, io.Discard); !errors.Is(err, database.ErrInvalidSnapshot) {
					t.Fatal("invalid bounds or label accepted", err)
				}
				if _, err := os.Lstat(interrupted); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refused copy retained files")
				}
			}

			if err := nosql.CopyClosedFiles(t.Context(), driver, source, source, limits, io.Discard); !errors.Is(err, database.ErrInvalidSnapshot) {
				t.Fatal("source accepted as destination", err)
			}
			if driver != nosql.BBoltDriver {
				tight := limits
				tight.MaxFiles = 1
				if err := nosql.CopyClosedFiles(t.Context(), driver, source, interrupted, tight, io.Discard); !errors.Is(err, database.ErrInvalidSnapshot) {
					t.Fatal("directory file limit not enforced", err)
				}
				unexpected := filepath.Join(source, "unfinished")
				if err := os.WriteFile(unexpected, []byte("public test marker"), 0600); err != nil {
					t.Fatal(err)
				}
				refusal := nosql.CopyClosedFiles(t.Context(), driver, source, interrupted, limits, io.Discard)
				removal := os.Remove(unexpected)
				if !errors.Is(refusal, database.ErrInvalidSnapshot) || removal != nil {
					t.Fatal("unexpected file accepted or fixture cleanup failed", errors.Join(refusal, removal))
				}
				if _, err := os.Stat(interrupted); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("rejected directory left a copy")
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := nosql.CopyClosedFiles(ctx, driver, source, interrupted, limits, io.Discard); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation was lost")
			}
			after := flatFiles(t, parent)
			for name, digest := range before {
				if after[name] != digest {
					t.Fatal("source changed")
				}
			}
			var second bytes.Buffer
			if err := nosql.CopyClosedFiles(t.Context(), driver, source, "", limits, &second); err != nil ||
				sha256.Sum256(second.Bytes()) != sha256.Sum256(stream.Bytes()) {
				t.Fatal("physical seal is not stable", err)
			}
		})
	}
}

func TestClosedStoreRefusesUnsupported(t *testing.T) {
	for _, driver := range []string{"mysql", "postgresql", "unknown", "badger", "BBOLT"} {
		parent := t.TempDir()
		err := nosql.CopyClosedFiles(t.Context(), driver, filepath.Join(parent, "source"), filepath.Join(parent, "copy"), database.ClosedFileLimits{
			MaxFiles:       1,
			MaxBytes:       1,
			SingleFileName: "authority.db",
		}, io.Discard)
		if !errors.Is(err, database.ErrOpNotSupported) {
			t.Fatal("unsupported or noncanonical driver accepted", driver)
		}
		entries, err := os.ReadDir(parent)
		if err != nil || len(entries) != 0 {
			t.Fatal("unsupported driver touched disk")
		}
	}
}
