// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestLocalKeyspaceInvalidOptions(t *testing.T) {
	cases := []struct {
		name   string
		change func(*nosql.LocalKeyspaceOptions)
	}{
		{"empty-file", func(o *nosql.LocalKeyspaceOptions) { o.FileName = "" }},
		{"current-dir", func(o *nosql.LocalKeyspaceOptions) { o.FileName = "." }},
		{"parent-dir", func(o *nosql.LocalKeyspaceOptions) { o.FileName = ".." }},
		{"parent-path", func(o *nosql.LocalKeyspaceOptions) { o.FileName = "../outside" }},
		{"unix-path", func(o *nosql.LocalKeyspaceOptions) { o.FileName = "nested/store" }},
		{"windows-path", func(o *nosql.LocalKeyspaceOptions) { o.FileName = `nested\store` }},
		{"volume", func(o *nosql.LocalKeyspaceOptions) { o.FileName = "C:store" }},
		{"nul", func(o *nosql.LocalKeyspaceOptions) { o.FileName = "bad\x00name" }},
		{"large-file", func(o *nosql.LocalKeyspaceOptions) { o.FileName = strings.Repeat("a", 256) }},
		{"empty-table", func(o *nosql.LocalKeyspaceOptions) { o.Table = nil }},
		{"large-table", func(o *nosql.LocalKeyspaceOptions) { o.Table = bytes.Repeat([]byte("t"), 256) }},
		{"zero-wait", func(o *nosql.LocalKeyspaceOptions) { o.LockTimeout = 0 }},
		{"negative-wait", func(o *nosql.LocalKeyspaceOptions) { o.LockTimeout = -1 }},
		{"read-create", func(o *nosql.LocalKeyspaceOptions) { o.ReadOnly = true }},
		{"borrowed-writer", func(o *nosql.LocalKeyspaceOptions) { o.BorrowedReadLock = true }},
	}
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					dir := t.TempDir()
					options := localKeyspaceOptions()
					original := flatFiles(t, dir)
					tc.change(&options)
					store, err := nosql.OpenLocalKeyspace(driver, dir, options)
					if store != nil {
						ownLocalKeyspace(t, store)()
						t.Fatal("invalid options exposed a handle")
					}
					if !errors.Is(err, database.ErrInvalidTransaction) {
						t.Fatalf("invalid options diagnostic: %v", err)
					}
					if !reflect.DeepEqual(original, flatFiles(t, dir)) {
						t.Fatal("invalid options accessed disk")
					}
				})
			}
		})
	}
	if store, err := nosql.OpenLocalKeyspace("bbolt", "", localKeyspaceOptions()); store != nil || !errors.Is(err, database.ErrInvalidTransaction) {
		t.Fatalf("empty directory accepted: %v", err)
	}
	for _, driver := range []string{"mysql", "postgresql", "unknown", ""} {
		t.Run(driver, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "absent")
			store, err := nosql.OpenLocalKeyspace(driver, dir, localKeyspaceOptions())
			if store != nil || err == nil {
				t.Fatal("shared or unknown driver accepted")
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("shared or unknown driver created files")
			}
		})
	}
}

func TestLocalKeyspaceExistingOnly(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, state := range []string{"missing", "empty", "directory"} {
			t.Run(driver+"/"+state, func(t *testing.T) {
				dir := t.TempDir()
				options := localKeyspaceOptions()
				options.ExistingOnly = true
				name := options.FileName
				if driver != "bbolt" {
					name = "MANIFEST"
				}
				path := filepath.Join(dir, name)
				if state == "empty" {
					if err := os.WriteFile(path, nil, 0600); err != nil {
						t.Fatal(err)
					}
				} else if state == "directory" {
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
				before := flatFiles(t, dir)
				store, err := nosql.OpenLocalKeyspace(driver, dir, options)
				if store != nil {
					ownLocalKeyspace(t, store)()
					t.Fatal("invalid existing store exposed a handle")
				}
				if _, unavailable := nosql.DriverScope(driver); unavailable != nil {
					if !errors.Is(err, database.ErrOpNotSupported) {
						t.Fatalf("omitted driver diagnostic: %v", err)
					}
				} else if !errors.Is(err, database.ErrInvalidStoreLayout) {
					t.Fatalf("invalid existing store diagnostic: %v", err)
				}
				if !reflect.DeepEqual(before, flatFiles(t, dir)) {
					t.Fatal("failed open altered source")
				}
			})
		}
	}
}

func TestLocalKeyspaceRetainsNativeWriterLock(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			dir := t.TempDir()
			options := localKeyspaceOptions()
			store, err := nosql.OpenLocalKeyspace(driver, dir, options)
			if _, unavailable := nosql.DriverScope(driver); unavailable != nil {
				if store != nil || !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatalf("omitted driver accepted: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ownLocalKeyspace(t, store)
			options.ExistingOnly = true
			other, err := nosql.OpenLocalKeyspace(driver, dir, options)
			if other != nil {
				ownLocalKeyspace(t, other)()
				t.Fatal("second writer exposed a handle")
			}
			if err == nil {
				t.Fatal("second writer accepted")
			}
		})
	}
}
