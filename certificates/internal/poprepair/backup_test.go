// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package poprepair

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/smallstep/nosql"
)

func TestCopyStableDatabase(t *testing.T) {
	for _, directory := range []bool{false, true} {
		name := "file"
		if directory {
			name = "directory"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			maintenancetest.PrivateDirectory(t, root)
			source := filepath.Join(root, "source")
			entry := source
			if directory {
				entry = filepath.Join(source, "nested", "data")
				if err := os.MkdirAll(filepath.Dir(entry), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(entry, []byte("database state"), 0600); err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(root, "backup")
			backup, err := CopyStableDatabase(source, destination)
			if err != nil || backup == nil || len(backup.Files) != 1 {
				t.Fatalf("stable backup: %v", err)
			}
			copied := destination
			if directory {
				copied = filepath.Join(destination, "nested", "data")
			}
			data, err := os.ReadFile(copied)
			if err != nil || string(data) != "database state" {
				t.Fatalf("backed-up data changed: %v", err)
			}
			if _, err := CopyStableDatabase(source, destination); err == nil {
				t.Fatal("existing backup destination was overwritten")
			}
			if _, err := CopyStableDatabase(source,
				filepath.Join(source, "inside")); err == nil {
				t.Fatal("backup inside source was accepted")
			}
		})
	}
}

func TestCopyStableDatabaseReopensRealStore(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			root := t.TempDir()
			maintenancetest.PrivateDirectory(t, root)
			source := filepath.Join(root, "live.db")
			var options []nosql.Option
			if driver != "bbolt" {
				options = append(options,
					nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
			}
			live, err := nosql.New(driver, source, options...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = live.Close() })
			if err := live.CreateTable([]byte("proof")); err != nil {
				t.Fatal(err)
			}
			if err := live.Set([]byte("proof"), []byte("order"),
				[]byte("durable")); err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(root, "backup.db")
			if _, err := CopyStableDatabase(source, destination); err != nil {
				t.Fatal(err)
			}
			copy, err := nosql.New(driver, destination, options...)
			if err != nil {
				t.Fatalf("copied database could not be opened: %v", err)
			}
			defer copy.Close()
			value, err := copy.Get([]byte("proof"), []byte("order"))
			if err != nil || string(value) != "durable" {
				t.Fatalf("copied database changed the order: %v", err)
			}
		})
	}
}

func TestCopyStableDatabaseRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	maintenancetest.PrivateDirectory(t, root)
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(source, "link")); err != nil {
		t.Skipf("symlink creation is unavailable on this platform: %v", err)
	}
	if _, err := CopyStableDatabase(source,
		filepath.Join(root, "backup")); err == nil {
		t.Fatal("symlink in database was followed")
	}
}

func TestCopyStableDatabaseRequiresPrivateParent(t *testing.T) {
	root := t.TempDir()
	maintenancetest.PrivateDirectory(t, root)
	source := filepath.Join(root, "source")
	if err := os.WriteFile(source, []byte("synthetic database"), 0600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(root, "public")
	if err := os.Mkdir(public, 0700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, public)
	} else if err := os.Chmod(public, 0755); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(public, "backup")
	if _, err := CopyStableDatabase(source, destination); err == nil {
		t.Fatal("public backup parent accepted")
	}
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		t.Fatalf("backup created under public parent: %v", err)
	}
	privateDestination := t.TempDir()
	maintenancetest.PrivateDirectory(t, privateDestination)
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, root)
	} else if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := CopyStableDatabase(source,
		filepath.Join(privateDestination, "backup")); err == nil {
		t.Fatal("database under public source parent accepted")
	}
	link := filepath.Join(root, "linked-parent")
	if err := os.Symlink(root, link); err == nil {
		if _, err := CopyStableDatabase(source,
			filepath.Join(link, "backup")); err == nil {
			t.Fatal("linked backup parent accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
}
