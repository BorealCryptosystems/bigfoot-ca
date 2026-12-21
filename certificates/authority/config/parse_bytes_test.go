// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestParseConfigurationBytesPreservesFileContract(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	raw := []byte(`{"db":{"type":"bbolt","dataSource":"relative.db"}}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	fromBytes, err := ParseConfigurationBytes(raw, path)
	if err != nil {
		t.Fatal(err)
	}
	if fromBytes.Filepath() != fromFile.Filepath() ||
		fromBytes.DB.DataSource != fromFile.DB.DataSource ||
		!fromBytes.WasLoadedFromFile() {
		t.Fatal("byte parser changed the file or relative-path contract")
	}
	if _, err := ParseConfigurationBytes([]byte(`{"db":`), path); err == nil {
		t.Fatal("incomplete JSON accepted")
	}
	if _, err := ParseConfigurationBytes(bytes.Repeat([]byte("x"),
		MaxConfigurationFileSize+1), path); err == nil {
		t.Fatal("oversized JSON accepted")
	}
}
