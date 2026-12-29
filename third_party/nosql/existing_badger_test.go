// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestBadgerExistingFileOptions(t *testing.T) {
	for _, driver := range []string{nosql.BadgerV1Driver, nosql.BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			for _, fault := range []string{"none", "manifest", "value logs", "value directory"} {
				t.Run(fault, func(t *testing.T) {
					root := t.TempDir()
					path := filepath.Join(root, "tables")
					values := filepath.Join(root, "values")
					store, err := nosql.New(driver, path, nosql.WithValueDir(values))
					if err != nil {
						t.Fatal(err)
					}
					if err := store.CreateTable([]byte("table")); err != nil {
						t.Fatal(err)
					}
					if err := store.Set([]byte("table"), []byte("key"), []byte("before")); err != nil {
						t.Fatal(err)
					}
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
					switch fault {
					case "manifest":
						if err := os.Remove(filepath.Join(path, "MANIFEST")); err != nil {
							t.Fatal(err)
						}
					case "value logs":
						entries, err := os.ReadDir(values)
						if err != nil {
							t.Fatal(err)
						}
						for _, entry := range entries {
							if strings.HasSuffix(entry.Name(), ".vlog") {
								if err := os.Remove(filepath.Join(values, entry.Name())); err != nil {
									t.Fatal(err)
								}
							}
						}
					case "value directory":
						values = filepath.Join(root, "absent-values")
					}
					before := existingBadgerFiles(t, root)
					options := database.FileOptions{
						ExistingOnly: true,
						LockTimeout:  time.Second,
					}
					store, err = nosql.New(driver, path, nosql.WithValueDir(values), nosql.WithFileOptions(options))
					if fault != "none" {
						if err == nil && store != nil {
							if closeErr := store.Close(); closeErr != nil {
								t.Error(closeErr)
							}
						}
						if !errors.Is(err, database.ErrInvalidStoreLayout) {
							t.Fatal("missing layout was not refused", err)
						}
						if !reflect.DeepEqual(before, existingBadgerFiles(t, root)) {
							t.Fatal("refused open changed existing files")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if err := store.Set([]byte("table"), []byte("key"), []byte("after")); err != nil {
						t.Fatal(err)
					}
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
					options.ReadOnly = true
					store, err = nosql.New(driver, path, nosql.WithValueDir(values), nosql.WithFileOptions(options))
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := store.Close(); err != nil {
							t.Error(err)
						}
					}()
					value, err := store.Get([]byte("table"), []byte("key"))
					if err != nil || string(value) != "after" {
						t.Fatal("existing value directory was not used", err)
					}
					if err := store.Set([]byte("table"), []byte("key"), []byte("forbidden")); err == nil {
						t.Fatal("read-only open permitted a write")
					}
				})
			}
		})
	}
}

func existingBadgerFiles(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	result := make(map[string][32]byte)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			result[path] = [32]byte{}
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		hash := sha256.New()
		_, copyErr := io.Copy(hash, file)
		if err := errors.Join(copyErr, file.Close()); err != nil {
			return err
		}
		var digest [32]byte
		copy(digest[:], hash.Sum(nil))
		result[path] = digest
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}
