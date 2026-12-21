// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func TestParseInitOptionsSeparatesInspectionAndInitialization(t *testing.T) {
	if _, err := parseInitOptions([]string{"--config", "ca.json"}); err == nil {
		t.Fatal("SQL initialization accepted an active-service request")
	}
	parsed, err := parseInitOptions([]string{
		"--config", "ca.json", "--init-db-config", "init.json",
		"--inspect-target",
	})
	if err != nil || parsed.configPath != "ca.json" ||
		parsed.initDBPath != "init.json" || !parsed.inspectTarget {
		t.Fatalf("valid SQL target inspection options: %+v, %v", parsed, err)
	}
	if _, err := parseInitOptions([]string{
		"--config", "ca.json", "--init-db-config", "init.json",
		"--repair", "--offline-confirmed",
	}); err == nil {
		t.Fatal("unsupported SQL repair option was accepted")
	}
	if _, err := parseInitOptions([]string{
		"--config", "ca.json", "--init-db-config", "init.json",
		"--offline-confirmed",
	}); err == nil {
		t.Fatal("SQL initialization accepted missing principal and target binding")
	}
}

func TestSQLInitializerRejectsSharedCAConfigBeforeDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	if err := os.WriteFile(path, []byte(`{"password":"SYNTHETIC-SECRET"}`), 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, path)
	} else if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	err := runWithOutput(context.Background(), []string{
		"--config", path, "--init-db-config", filepath.Join(t.TempDir(), "missing.json"),
		"--inspect-target",
	}, io.Discard)
	if err == nil || err.Error() != "cannot load CA configuration" ||
		strings.Contains(err.Error(), "SYNTHETIC-SECRET") {
		t.Fatalf("shared CA configuration accepted or leaked: %v", err)
	}
}

func TestSQLInitializerResolvesRelativeConfigurationArguments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.json")
	if err := os.WriteFile(path,
		[]byte(`{"db":{"type":"bbolt","dataSource":"relative.db"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relativeConfig, err := filepath.Rel(cwd, path)
	if err != nil {
		t.Fatal(err)
	}
	relativeDB, err := filepath.Rel(cwd, filepath.Join(dir, "missing-init.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = runWithOutput(context.Background(), []string{
		"--config", relativeConfig, "--init-db-config", relativeDB,
		"--inspect-target",
	}, io.Discard)
	if err == nil || err.Error() != "cannot read private initialization DB configuration" {
		t.Fatalf("relative CA path was not resolved before SQL preflight: %v", err)
	}
}
