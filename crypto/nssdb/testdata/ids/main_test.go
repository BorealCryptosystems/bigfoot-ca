// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smallstep/nosql/nssstore"
)

func fixture(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"cert9.db", "key4.db"} {
		data, err := os.ReadFile(filepath.Join("..", version, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestIdentifiers(t *testing.T) {
	for _, version := range []string{"v3.51", "v3.107"} {
		t.Run(version, func(t *testing.T) {
			dir := fixture(t, version)
			want, err := os.ReadFile(filepath.Join("..", version, "ids.txt"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := identifiers(context.Background(), dir)
			if err != nil || got != strings.ReplaceAll(string(want), "\r\n", "\n") {
				t.Fatalf("identifiers = %q, %v; want %q", got, err, want)
			}
		})
	}
}

func TestIdentifiersMissingStore(t *testing.T) {
	dir := t.TempDir()
	if output, err := identifiers(context.Background(), dir); err == nil || output != "" {
		t.Fatalf("missing store: %q, %v", output, err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatalf("inspection created files: %v, %v", files, err)
	}
}

func TestIdentifiersMissingObject(t *testing.T) {
	dir := fixture(t, "v3.107")
	ctx := context.Background()
	store, err := nssstore.Open(ctx, dir, []string{"a0"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []uint32
	err = store.Read(ctx, nssstore.Public, nssstore.Selection{
		Equal: map[string][]byte{"a0": {0, 0, 0, 1}},
	}, func(record nssstore.Record) error {
		ids = append(ids, record.ID)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if err := store.Delete(ctx, nssstore.Public, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if output, err := identifiers(ctx, dir); err == nil || output != "" {
		t.Fatalf("incomplete fixture: %q, %v", output, err)
	}
}
