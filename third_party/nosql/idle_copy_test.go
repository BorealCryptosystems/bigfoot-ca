// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/smallstep/nosql"
)

// These tests exercise the file-copy boundary with real files. The application
// integration tests separately exercise its platform ACL policy and real stores.
func idleTestProtection(t *testing.T, root string) nosql.LocalCopyProtection {
	t.Helper()
	parent, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	return nosql.LocalCopyProtection{
		Paths: func() error {
			current, err := os.Stat(root)
			if err != nil || !os.SameFile(parent, current) {
				return errors.Join(errors.New("test parent changed"), err)
			}
			return nil
		},
		Directory: func(path string) error {
			info, err := os.Lstat(path)
			if err != nil || !info.IsDir() {
				return errors.Join(errors.New("not a directory"), err)
			}
			return nil
		},
		File: func(file *os.File) bool {
			info, err := file.Stat()
			return err == nil && info.Mode().IsRegular()
		},
	}
}

func TestIdleLocalFiles(t *testing.T) {
	root := t.TempDir()
	source, target := filepath.Join(root, "source"), filepath.Join(root, "target")
	if err := os.MkdirAll(filepath.Join(source, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"data": "public fixture", "LOCK": "transient", filepath.Join("nested", "LOCK"): "retained"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := nosql.CopyIdleLocalFiles(source, target, idleTestProtection(t, root))
	if err != nil {
		t.Fatal(err)
	}
	want := []nosql.LocalFileDigest{
		{Path: "data", Size: 14, Hash: sha256.Sum256([]byte("public fixture"))},
		{Path: filepath.Join("nested", "LOCK"), Size: 8, Hash: sha256.Sum256([]byte("retained"))},
	}
	if !slices.Equal(files, want) {
		t.Fatal("inventory framing or root lock handling changed")
	}
	if _, err := os.Lstat(filepath.Join(target, "LOCK")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("transient root lock was copied", err)
	}
	if _, err := nosql.CopyIdleLocalFiles(source, target, idleTestProtection(t, root)); err == nil {
		t.Fatal("existing target accepted")
	}
	again, err := nosql.InspectIdleLocalFiles(target)
	if err != nil || !slices.Equal(again, want) {
		t.Fatal("refused copy changed existing target", err)
	}
}

func TestIdleLocalFileRefusals(t *testing.T) {
	for _, scenario := range []string{"missing-policy", "deny-file", "deny-paths", "mutation"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			source, target := filepath.Join(root, "source"), filepath.Join(root, "target")
			if err := os.WriteFile(source, []byte("before"), 0600); err != nil {
				t.Fatal(err)
			}
			policy := idleTestProtection(t, root)
			failure := errors.New("test policy refusal")
			switch scenario {
			case "missing-policy":
				policy.File = nil
			case "deny-file":
				policy.File = func(*os.File) bool { return false }
			case "deny-paths":
				policy.Paths = func() error { return failure }
			case "mutation":
				check := policy.File
				policy.File = func(file *os.File) bool {
					if err := os.WriteFile(source, []byte("after!"), 0600); err != nil {
						t.Fatal(err)
					}
					return check(file)
				}
			}
			files, err := nosql.CopyIdleLocalFiles(source, target, policy)
			if err == nil || files != nil {
				t.Fatal("invalid copy succeeded")
			}
			if scenario == "deny-paths" && !errors.Is(err, failure) {
				t.Fatal("lost protection error", err)
			}
			if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed copy retained an owned partial target", err)
			}
			if _, err := nosql.CopyIdleLocalFiles(source, source, idleTestProtection(t, root)); err == nil {
				t.Fatal("overlapping paths accepted")
			}
		})
	}
}

func TestIdleLocalCopyOpenRefusals(t *testing.T) {
	root := t.TempDir()
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2", "badger", "BBOLT", "mysql", "postgresql", "unknown"} {
		path := filepath.Join(root, driver)
		store, err := nosql.OpenLocalCopy(driver, path)
		if err == nil || store != nil {
			if store != nil {
				if closeErr := store.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			}
			t.Fatal("missing or unsupported copy accepted", driver)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("refused copy open created a store", err)
	}
}

func TestIdleLocalCopyReplacedTarget(t *testing.T) {
	for _, directory := range []bool{false, true} {
		name := "file"
		if directory {
			name = "directory"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			source, target := filepath.Join(root, "source"), filepath.Join(root, "target")
			moved := filepath.Join(root, "moved")
			input, output, retained := source, target, moved
			if directory {
				if err := os.Mkdir(source, 0700); err != nil {
					t.Fatal(err)
				}
				input, output, retained = filepath.Join(source, "data"), filepath.Join(target, "data"), filepath.Join(moved, "data")
			}
			if err := os.WriteFile(input, []byte("before"), 0600); err != nil {
				t.Fatal(err)
			}
			policy := idleTestProtection(t, root)
			check := policy.Paths
			calls := 0
			failure := errors.New("replacement during path verification")
			policy.Paths = func() error {
				if err := check(); err != nil {
					return err
				}
				calls++
				if calls == 1 {
					return nil
				}
				if err := os.Rename(target, moved); err != nil {
					t.Fatal(err)
				}
				if directory {
					if err := os.Mkdir(target, 0700); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(output, []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
				return failure
			}
			if files, err := nosql.CopyIdleLocalFiles(source, target, policy); files != nil || !errors.Is(err, failure) {
				t.Fatal("replaced target accepted or cause lost", err)
			}
			for path, expected := range map[string]string{output: "foreign", retained: "before"} {
				data, err := os.ReadFile(path)
				if err != nil || string(data) != expected {
					t.Fatal("cleanup touched a replaced or displaced root", err)
				}
			}
		})
	}
}
