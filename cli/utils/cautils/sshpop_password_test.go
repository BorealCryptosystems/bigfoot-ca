//go:build go1.27

// Copyright 2026 BorealCryptosystems.
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/urfave/cli"
	"golang.org/x/crypto/ssh"
)

func TestCompositeSSHPOPPasswordReadAndClear(t *testing.T) {
	key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	keyFile := filepath.Join(t.TempDir(), "composite.key")
	if _, err := pemutil.Serialize(key,
		pemutil.WithOpenSSH(true),
		pemutil.WithPassword(password),
		pemutil.ToFile(keyFile, 0o600)); err != nil {
		t.Fatal(err)
	}

	owned := make([]byte, len(password)+4)
	copy(owned, password)
	copy(owned[len(password):], []byte("    "))
	parsed, err := parseCompositeSSHPOPPrivateKey(keyFile, owned[:len(password)])
	if err != nil {
		t.Fatal(err)
	}
	decoded, ok := parsed.(*ssh.CompositePrivateKey)
	if !ok || !decoded.Equal(key) {
		t.Fatal("composite key was not opened")
	}
	if !allZero(owned) {
		t.Fatal("password buffer or trimmed capacity was not cleared")
	}

	wrong := make([]byte, len(password)+4)
	copy(wrong, password)
	wrong[0] ^= 1
	if _, err := parseCompositeSSHPOPPrivateKey(keyFile, wrong[:len(password)]); err == nil {
		t.Fatal("wrong password accepted")
	}
	if !allZero(wrong) {
		t.Fatal("wrong password buffer was not cleared")
	}

	missing := bytes.Clone(password)
	if _, err := parseCompositeSSHPOPPrivateKey(filepath.Join(t.TempDir(), "missing.key"), missing); err == nil {
		t.Fatal("missing key accepted")
	}
	if !allZero(missing) {
		t.Fatal("password buffer was not cleared after key read error")
	}
	emptyView := []byte(" \t\n")
	if _, err := parseCompositeSSHPOPPrivateKey(keyFile, emptyView[:0]); err == nil || err.Error() != "SSHPOP composite password file is empty" {
		t.Fatalf("empty password file did not fail closed: %v", err)
	}
	if !allZero(emptyView) {
		t.Fatal("trimmed empty password buffer was not cleared")
	}
}

func TestCompositeSSHPOPPasswordFilePriority(t *testing.T) {
	key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	defer clear(random)
	password := make([]byte, hex.EncodedLen(len(random)))
	hex.Encode(password, random)
	defer clear(password)
	keyFile := filepath.Join(t.TempDir(), "composite.key")
	if _, err := pemutil.Serialize(key,
		pemutil.WithOpenSSH(true),
		pemutil.WithPassword(password),
		pemutil.ToFile(keyFile, 0o600)); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(t.TempDir(), "valid-password")
	validFileBytes := make([]byte, len(password)+1)
	copy(validFileBytes, password)
	validFileBytes[len(password)] = '\n'
	if err := os.WriteFile(valid, validFileBytes, 0o600); err != nil {
		clear(validFileBytes)
		t.Fatal(err)
	}
	clear(validFileBytes)
	invalid := filepath.Join(t.TempDir(), "invalid-password")
	wrong := bytes.Clone(password)
	wrong[0] ^= 1
	defer clear(wrong)
	if err := os.WriteFile(invalid, wrong, 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty-password")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	whitespace := filepath.Join(t.TempDir(), "whitespace-password")
	if err := os.WriteFile(whitespace, []byte(" \t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newContext := func(provisionerFile, adminFile, passwordFile string) *cli.Context {
		t.Helper()
		set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
		set.String("provisioner-password-file", provisionerFile, "")
		set.String("admin-password-file", adminFile, "")
		set.String("password-file", passwordFile, "")
		return cli.NewContext(cli.NewApp(), set, nil)
	}
	for _, tc := range []struct {
		name            string
		provisionerFile string
		adminFile       string
		passwordFile    string
		wantSuccess     bool
		wantError       string
	}{
		{"provisioner first", valid, invalid, invalid, true, ""},
		{"admin second", "", valid, invalid, true, ""},
		{"password third", "", "", valid, true, ""},
		{"no fallback after wrong higher priority", invalid, valid, valid, false, ""},
		{"no fallback after missing higher priority", filepath.Join(t.TempDir(), "absent"), valid, valid, false, ""},
		{"no fallback after empty higher priority", empty, valid, valid, false, "SSHPOP composite password file is empty"},
		{"no fallback after whitespace higher priority", whitespace, valid, valid, false, "SSHPOP composite password file is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := newContext(tc.provisionerFile, tc.adminFile, tc.passwordFile)
			got, err := readCompositeSSHPOPPrivateKey(ctx, keyFile)
			if tc.wantSuccess {
				if err != nil {
					t.Fatalf("selected password rejected: %v", err)
				}
				decoded, ok := got.(*ssh.CompositePrivateKey)
				if !ok || !decoded.Equal(key) {
					t.Fatal("wrong key loaded")
				}
			} else if err == nil {
				t.Fatal("lower-priority password was accepted")
			} else if tc.wantError != "" && !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("wrong refusal for selected password file: %v", err)
			}
		})
	}
}

func allZero(b []byte) bool {
	for _, value := range b {
		if value != 0 {
			return false
		}
	}
	return true
}
