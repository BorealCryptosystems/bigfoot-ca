// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func TestParseOptions(t *testing.T) {
	args := []string{"--config", "ca.json", "--order", "order-1",
		"--backup", "backup", "--report", "report.jsonl",
		"--operator", "operator-1"}
	o, err := parseOptions(args)
	if err != nil || o.orderID != "order-1" || o.backupPath != "backup" {
		t.Fatalf("valid offline repair options rejected: %+v, %v", o, err)
	}
	for _, invalid := range [][]string{
		{},
		{"--config", "ca.json", "--order", "order-1"},
		append(append([]string{}, args...), "extra"),
		{"--config", "ca.json", "--order", "bad\norder",
			"--backup", "backup", "--report", "report.jsonl",
			"--operator", "operator-1"},
	} {
		if _, err := parseOptions(invalid); err == nil {
			t.Fatalf("invalid options accepted: %q", invalid)
		}
	}
}

func TestPoPRepairRejectsSharedCAConfigBeforeBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.json")
	if err := os.WriteFile(path, []byte(`{"password":"SYNTHETIC-SECRET"}`), 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, path)
	} else if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "backup")
	err := run(context.Background(), []string{
		"--config", path, "--order", "order-1", "--backup", backup,
		"--report", filepath.Join(dir, "report.jsonl"), "--operator", "operator",
	}, bytes.NewBuffer(nil), io.Discard)
	if err == nil || err.Error() != "cannot load private CA configuration" {
		t.Fatalf("shared CA configuration accepted or leaked: %v", err)
	}
	if _, err := os.Lstat(backup); !os.IsNotExist(err) {
		t.Fatalf("backup created before CA config refusal: %v", err)
	}
}

func TestPoPRepairStoreRequiresPrivateParent(t *testing.T) {
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	path := filepath.Join(dir, "authority.db")
	if err := os.WriteFile(path, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkLocalPoPStorePath(path); err != nil {
		t.Fatalf("private store rejected: %v", err)
	}
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, dir)
	} else if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := checkLocalPoPStorePath(path); err == nil {
		t.Fatal("store under shared parent accepted")
	}
}

func TestPoPRepairResolvesRelativeOperatorPaths(t *testing.T) {
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	configPath := filepath.Join(dir, "ca.json")
	if err := os.WriteFile(configPath,
		[]byte(`{"db":{"type":"bbolt","dataSource":"relative.db"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, configPath)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relativeConfig, err := filepath.Rel(cwd, configPath)
	if err != nil {
		t.Fatal(err)
	}
	relativeBackup, err := filepath.Rel(cwd, filepath.Join(dir, "backup"))
	if err != nil {
		t.Fatal(err)
	}
	relativeReport, err := filepath.Rel(cwd, filepath.Join(dir, "report.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	err = run(context.Background(), []string{
		"--config", relativeConfig, "--order", "order-1",
		"--backup", relativeBackup, "--report", relativeReport,
		"--operator", "operator",
	}, bytes.NewBuffer(nil), io.Discard)
	if err == nil || err.Error() != "offline PoP repair requires a qualified local CA configuration" {
		t.Fatalf("relative operator paths were not resolved: %v", err)
	}
}

func TestReadPasswordRequiresPrivateRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte("secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	password, err := readPassword(path)
	if err != nil || string(password) != "secret" {
		t.Fatalf("private password file rejected: %v", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relativePath, err := filepath.Rel(cwd, path)
	if err != nil {
		t.Fatal(err)
	}
	relativePassword, err := readPassword(relativePath)
	if err != nil || string(relativePassword) != "secret" {
		t.Fatalf("relative private password file rejected: %v", err)
	}
	clear(relativePassword)
	clear(password)
	if string(password) != "\x00\x00\x00\x00\x00\x00" {
		t.Fatal("controlled password bytes were not cleared")
	}
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, path)
	} else if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(path); err == nil {
		t.Fatal("shared password file accepted")
	}
	if runtime.GOOS == "windows" {
		maintenancetest.PrivateFile(t, path)
	} else if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "linked-password")
	if err := os.Symlink(path, link); err == nil {
		if _, err := readPassword(link); err == nil {
			t.Fatal("linked password file accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	if _, err := readPassword(filepath.Dir(path)); err == nil {
		t.Fatal("directory accepted as password file")
	}
	if _, err := readPassword("password"); err == nil {
		t.Fatal("relative password path accepted")
	}
}
