//go:build windows

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package maintenancetest

import (
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

// PrivateFile removes inherited read access from a synthetic test file.
func PrivateFile(t *testing.T, path string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("icacls", path, "/inheritance:r", "/grant:r",
		"*"+user.User.Sid.String()+":F", "*S-1-5-18:F", "*S-1-5-32-544:F")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("private test ACL: %v: %s", err, output)
	}
}

// PrivateDirectory restricts a synthetic directory and files created below it.
func PrivateDirectory(t *testing.T, path string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("icacls", path, "/inheritance:r", "/grant:r",
		"*"+user.User.Sid.String()+":(OI)(CI)F",
		"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("private test directory ACL: %v: %s", err, output)
	}
}

// PublicFile grants Everyone read access for a negative ACL test.
func PublicFile(t *testing.T, path string) {
	t.Helper()
	cmd := exec.Command("icacls", path, "/grant", "*S-1-1-0:R")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("public test ACL: %v: %s", err, output)
	}
}
