// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestReadMTCAccountKeyEncryptedJWK(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(&jose.JSONWebKey{Key: privateKey})
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("mtc-account-test-password")
	encrypted, err := jose.Encrypt(encoded, jose.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	serialized, err := encrypted.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "account.jwe")
	passwordFile := filepath.Join(dir, "password.txt")
	if err := os.WriteFile(keyFile, []byte(serialized), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passwordFile, append(password, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	key, err := readMTCAccountKey(keyFile, passwordFile, mtcDefaultAccountKeyMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	actual, ok := key.Key.(ed25519.PrivateKey)
	if !ok || !actual.Public().(ed25519.PublicKey).Equal(privateKey.Public()) {
		t.Fatal("account key changed after decryption")
	}
	if err := os.WriteFile(passwordFile, []byte("incorrect\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMTCAccountKey(keyFile, passwordFile, mtcDefaultAccountKeyMaxBytes); err == nil {
		t.Fatal("incorrect account key password was accepted")
	}
}
