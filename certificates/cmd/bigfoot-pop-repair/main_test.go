// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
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

func TestReadPasswordRequiresPrivateRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte("secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	password, err := readPassword(path)
	if err != nil || string(password) != "secret" {
		t.Fatalf("private password file rejected: %v", err)
	}
	clear(password)
	if string(password) != "\x00\x00\x00\x00\x00\x00" {
		t.Fatal("controlled password bytes were not cleared")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := readPassword(path); err == nil {
			t.Fatal("world-readable password file accepted")
		}
	}
	if _, err := readPassword(filepath.Dir(path)); err == nil {
		t.Fatal("directory accepted as password file")
	}
}
