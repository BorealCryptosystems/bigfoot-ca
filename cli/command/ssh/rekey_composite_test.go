// Copyright 2026 BorealCryptosystems.
// SPDX-License-Identifier: Apache-2.0

package ssh

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestReadCompositeRekeyPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "password")
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	defer clear(random)
	password := make([]byte, hex.EncodedLen(len(random)))
	hex.Encode(password, random)
	defer clear(password)
	if err := os.WriteFile(path, password, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readCompositeRekeyPassword(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, password) {
		t.Fatal("password was not read exactly")
	}
	clear(got)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCompositeRekeyPassword(path); err == nil {
		t.Fatal("empty password accepted")
	}
	if _, err := readCompositeRekeyPassword(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing password file accepted")
	}
}

func TestClearCompositePassword(t *testing.T) {
	backing := make([]byte, 48)
	if _, err := rand.Read(backing); err != nil {
		t.Fatal(err)
	}
	defer clear(backing)
	password := backing[:32]
	clearCompositePassword(password)
	if !bytes.Equal(backing, make([]byte, len(backing))) {
		t.Fatal("password backing buffer was not fully erased")
	}
	clearCompositePassword(nil)
}

func TestClearCompositePasswordAfterTrim(t *testing.T) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	defer clear(random)
	password := make([]byte, hex.EncodedLen(len(random))+1)
	hex.Encode(password, random)
	password[len(password)-1] = '\n'
	defer clear(password)
	path := filepath.Join(t.TempDir(), "password-with-newline")
	if err := os.WriteFile(path, password, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readCompositeRekeyPassword(path)
	if err != nil {
		t.Fatal(err)
	}
	if cap(got) <= len(got) {
		t.Fatal("test did not exercise a trimmed backing buffer")
	}
	if !bytes.Equal(got, password[:len(password)-1]) {
		t.Fatal("password was not trimmed as expected")
	}
	clearCompositePassword(got)
	if !bytes.Equal(got[:cap(got)], make([]byte, cap(got))) {
		t.Fatal("trimmed password backing buffer was not fully erased")
	}
}
