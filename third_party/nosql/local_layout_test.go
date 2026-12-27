// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestLocalStoreDescription(t *testing.T) {
	for _, name := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(name, func(t *testing.T) {
			want := name
			if name == "badger" {
				want = "badgerv1"
			}
			canonical, err := nosql.CanonicalLocalDriver(strings.ToUpper(name))
			if _, unavailable := nosql.DriverScope(name); unavailable != nil {
				if err == nil || canonical != "" {
					t.Fatal("omitted local driver accepted")
				}
				return
			}
			if err != nil || canonical != want {
				t.Fatalf("canonical driver %q: %v", canonical, err)
			}
			if _, err := nosql.LocalStorePaths(name, "", ""); err == nil {
				t.Fatal("empty target accepted")
			}
			paths, err := nosql.LocalStorePaths(name, "primary", "")
			if err != nil {
				t.Fatal(err)
			}
			if name == "bbolt" {
				if !reflect.DeepEqual(paths, []nosql.LocalStoreTarget{{Path: "primary"}}) {
					t.Fatal(paths)
				}
				if _, err := nosql.LocalStorePaths(name, "primary", "values"); err == nil {
					t.Fatal("single-file value directory accepted")
				}
			} else {
				wantPaths := []nosql.LocalStoreTarget{{Path: "primary", Directory: true}, {Path: "primary", Directory: true}}
				if !reflect.DeepEqual(paths, wantPaths) {
					t.Fatal(paths)
				}
				wantPaths[1].Path = "values"
				paths, err = nosql.LocalStorePaths(name, "primary", "values")
				if err != nil || !reflect.DeepEqual(paths, wantPaths) {
					t.Fatalf("split targets: %v, %v", paths, err)
				}
			}
		})
	}
	for _, name := range []string{"mysql", "postgresql", "unknown", "", " bbolt"} {
		if got, err := nosql.CanonicalLocalDriver(name); err == nil || got != "" {
			t.Fatal("nonlocal driver accepted")
		}
		if got, err := nosql.LocalStorePaths(name, "primary", ""); err == nil || got != nil {
			t.Fatal("nonlocal paths accepted")
		}
		if got, err := nosql.InspectLocalStore(name, "primary", ""); err == nil || got != nil {
			t.Fatal("nonlocal inspection accepted")
		}
	}
}

func layoutFixture(t *testing.T, driver string) (base, primary, values string) {
	t.Helper()
	base = t.TempDir()
	primary = filepath.Join(base, "store")
	var options []nosql.Option
	if driver != "bbolt" {
		values = filepath.Join(base, "values")
		options = append(options, nosql.WithValueDir(values))
	}
	store, err := nosql.New(driver, primary, options...)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	if err := store.CreateTable([]byte("layout")); err != nil {
		t.Fatal(err)
	}
	if err := store.Set([]byte("layout"), []byte("public"), []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	return
}

func layoutDigests(t *testing.T, base string) map[string][32]byte {
	t.Helper()
	digests := map[string][32]byte{}
	err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digests[path] = sha256.Sum256(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return digests
}

func TestLocalStoreInspection(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			if _, err := nosql.CanonicalLocalDriver(driver); err != nil {
				if _, err := nosql.InspectLocalStore(driver, filepath.Join(t.TempDir(), "absent"), ""); err == nil {
					t.Fatal("omitted local driver inspected a store")
				}
				return
			}
			absent := filepath.Join(t.TempDir(), "absent")
			if _, err := nosql.InspectLocalStore(driver, absent, ""); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing store error lost its cause: %v", err)
			}
			base, primary, values := layoutFixture(t, driver)
			before := layoutDigests(t, base)
			info, err := nosql.InspectLocalStore(strings.ToUpper(driver), primary, values)
			if err != nil {
				t.Fatal(err)
			}
			actual, err := os.Stat(primary)
			if err != nil || !os.SameFile(info, actual) {
				t.Fatal("inspection changed primary identity")
			}
			if !reflect.DeepEqual(before, layoutDigests(t, base)) {
				t.Fatal("inspection changed store files")
			}
			if driver == "bbolt" {
				if _, err := nosql.InspectLocalStore(driver, primary, absent); err != nil {
					t.Fatal("single-file inspection changed the ignored ValueDir contract")
				}
			} else {
				if _, err := nosql.InspectLocalStore(driver, primary, absent); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("missing value directory accepted or cause lost")
				}
			}
			required := primary
			if driver != "bbolt" {
				required = filepath.Join(primary, "MANIFEST")
			}
			original, err := os.ReadFile(required)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(required, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := nosql.InspectLocalStore(driver, primary, values); !errors.Is(err, database.ErrInvalidStoreLayout) {
				t.Fatal("empty required file accepted")
			}
			if err := os.WriteFile(required, original, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := nosql.InspectLocalStore(driver, primary, values); err != nil {
				t.Fatal(err)
			}
			// A primary location of the wrong kind is always refused.
			wrong := t.TempDir()
			if driver != "bbolt" {
				wrong = filepath.Join(wrong, "file")
				if err := os.WriteFile(wrong, []byte("not a store"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := nosql.InspectLocalStore(driver, wrong, ""); err == nil {
				t.Fatal("wrong primary kind accepted")
			}
		})
	}
}
