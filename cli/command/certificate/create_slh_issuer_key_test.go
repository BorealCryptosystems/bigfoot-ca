// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHIssuerEncodingKeepsClassicalAndRejectsPlainSLH(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	slhKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	plainSLH, err := pemutil.Serialize(slhKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slhValidateIssuerSignerEncoding(
		slhKey, pem.EncodeToMemory(plainSLH)); err == nil {
		t.Fatal("unencrypted SLH issuer key accepted")
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	encryptedSLH, err := pemutil.Serialize(slhKey, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	encodedSLH := pem.EncodeToMemory(encryptedSLH)
	if _, err := slhValidateIssuerSignerEncoding(slhKey, encodedSLH); err != nil {
		t.Fatalf("encrypted SLH issuer key refused: %v", err)
	}
	if _, err := slhValidateIssuerSignerEncoding(
		slhKey, append(encodedSLH, encodedSLH...)); err == nil {
		t.Fatal("extra SLH issuer key block accepted")
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(edKey)
	plainClassical, err := pemutil.Serialize(edKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slhValidateIssuerSignerEncoding(
		edKey, pem.EncodeToMemory(plainClassical)); err != nil {
		t.Fatalf("inherited classical key form refused: %v", err)
	}
}

func TestSLHIssuerPasswordFileLimit(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	password := randomSLHOfflinePassword(t)
	defer clear(password)
	block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	keyPath := filepath.Join(folder, "issuer.key")
	encodedKey := pem.EncodeToMemory(block)
	if err := os.WriteFile(keyPath, encodedKey, 0o600); err != nil {
		t.Fatal(err)
	}
	limit := int64(len(encodedKey) + 32)
	passwordPath := filepath.Join(folder, "password")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := slhOfflineIssuerSigner("", keyPath, passwordPath, limit); err != nil {
		t.Fatalf("issuer signer refused under limit: %v", err)
	}
	oversized := make([]byte, limit+1)
	if _, err := rand.Read(oversized); err != nil {
		t.Fatal(err)
	}
	defer clear(oversized)
	if err := os.WriteFile(passwordPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := slhOfflineIssuerSigner("", keyPath, passwordPath, limit); err == nil {
		t.Fatal("issuer password above configured limit accepted")
	}
}

func TestSLHIssuerKeyRoutingDoesNotFallbackOnFileErrors(t *testing.T) {
	folder := t.TempDir()
	if !slhKMSKeyURI("pkcs11:object=issuer") ||
		!slhKMSKeyURI("awskms:key-id") ||
		slhKMSKeyURI("file:///tmp/issuer.key") ||
		slhKMSKeyURI("https://example.invalid/key") ||
		slhKMSKeyURI("foo:bar") ||
		slhKMSKeyURI(filepath.Join(folder, "missing.key")) ||
		slhKMSKeyURI("C:\\missing.key") {
		t.Fatal("KMS URI classification is ambiguous")
	}
	missing := filepath.Join(folder, "missing.key")
	if _, err := slhOfflineIssuerSigner("", missing, "", 1024); err == nil {
		t.Fatal("missing local key fell back to KMS")
	}
	if _, err := slhOfflineIssuerSigner("kms:", missing, "", 1024); err == nil {
		t.Fatal("missing absolute key fell back to explicit KMS")
	}
	if _, err := slhOfflineIssuerSigner("", folder, "", 1024); err == nil {
		t.Fatal("directory was accepted as issuer key")
	}
	broken := filepath.Join(folder, "broken.key")
	if err := os.Symlink(missing, broken); err == nil {
		if _, err := slhOfflineIssuerSigner("kms:", broken, "", 1024); err == nil {
			t.Fatal("broken local symlink fell back to KMS")
		}
	} else {
		t.Logf("broken symlink case not run on this filesystem: %v", err)
	}
}
