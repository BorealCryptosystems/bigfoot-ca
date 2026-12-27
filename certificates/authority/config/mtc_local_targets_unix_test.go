//go:build !windows

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestLocalStoreTopologyLinks(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "actual")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	authority := &db.Config{Type: "badgerv2", DataSource: path}
	mtc := &MTCConfig{ViewStore: &db.Config{Type: "badgerv2", DataSource: alias}}
	if err := mtc.validateLocalStoreTopology(authority); err == nil {
		t.Fatal("symlink aliases accepted as independent stores")
	}
}
