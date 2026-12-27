// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// Integration test: the configured root must be an approved, writable scratch
// directory on a second Windows volume. It stores synthetic data only.
func TestClosedStoreCrossVolume(t *testing.T) {
	root := os.Getenv("NOSQL_COPY_TEST_VOLUME")
	if root == "" {
		t.Skip("a second approved Windows test volume is not configured")
	}
	source := filepath.Join(t.TempDir(), "source")
	if !filepath.IsAbs(root) || strings.EqualFold(filepath.VolumeName(root), filepath.VolumeName(source)) {
		t.Fatal("test requires an absolute root on a second volume")
	}
	parent, err := os.MkdirTemp(root, "nosql-copy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if filepath.Dir(parent) != filepath.Clean(root) {
			t.Error("unexpected cleanup parent")
			return
		}
		if err := os.RemoveAll(parent); err != nil {
			t.Error(err)
		}
	})
	store, err := nosql.New("bbolt", source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if store != nil {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	if err := store.CreateTable([]byte("copy")); err != nil {
		t.Fatal(err)
	}
	if err := store.Set([]byte("copy"), []byte("public"), []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = nil
	target := filepath.Join(parent, "target")
	if err := nosql.CopyClosedFiles(t.Context(), "bbolt", source, target, database.ClosedFileLimits{
		MaxFiles: 1, MaxBytes: 1 << 20, SingleFileName: "data", Encoding: database.ClosedFileSchemaV1,
	}, io.Discard); err != nil {
		t.Fatal(err)
	}
	rows, err := nosql.ReadPrivateSnapshot(t.Context(), "bbolt", target, database.SnapshotLimits{
		MaxRows: 2, MaxBytes: 1024,
	})
	if err != nil || string(rows["copy"]["public"]) != "fixture" {
		t.Fatal("cross-volume copy is unreadable", err)
	}
}
