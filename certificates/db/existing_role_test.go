// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
)

func TestExistingRoleOpenDoesNotInitialize(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg := &Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "existing")}
			options := database.FileOptions{ExistingOnly: true, LockTimeout: time.Second}
			if opened, err := OpenExistingForRole(cfg, options); err == nil {
				_ = opened.Shutdown()
				t.Fatal("missing store created")
			}
			if _, err := os.Stat(cfg.DataSource); !os.IsNotExist(err) {
				t.Fatal("missing-store refusal left files", err)
			}
			created, err := OpenForRole(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := created.CreateTable([]byte("fixture")); err != nil {
				t.Fatal(err)
			}
			if err := created.Set([]byte("fixture"), []byte("key"), []byte("value")); err != nil {
				t.Fatal(err)
			}
			if err := created.Shutdown(); err != nil {
				t.Fatal(err)
			}
			options.ReadOnly = true
			opened, err := OpenExistingForRole(cfg, options)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := opened.Shutdown(); err != nil {
					t.Error(err)
				}
			}()
			if value, err := opened.Get([]byte("fixture"), []byte("key")); err != nil || string(value) != "value" {
				t.Fatal("existing data unavailable", err)
			}
			if err := opened.Set([]byte("fixture"), []byte("key"), []byte("changed")); err == nil {
				t.Fatal("read-only role opener permitted a mutation")
			}
		})
	}
}
