// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestKEMAccountCredentialJWERoundTrip(t *testing.T) {
	const directory = "https://ca.example.test/acme/pop-acme/directory"
	const accountURL = "https://ca.example.test/acme/pop-acme/account/one"
	password := []byte("test-only-account-password")
	for _, algorithm := range []string{jose.ES256, jose.MLDSA44,
		jose.MLDSA65, jose.MLDSA87} {
		t.Run(algorithm, func(t *testing.T) {
			kind, curve := "EC", "P-256"
			if algorithm != jose.ES256 {
				kind, curve = jose.AKP, algorithm
			}
			key, err := jose.GenerateJWK(kind, curve, algorithm, "sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "account.jwe")
			if err := writeKEMAccountCredential(path, directory,
				accountURL, key, password); err != nil {
				t.Fatal(err)
			}
			encoded, err := os.ReadFile(path)
			if err != nil || len(encoded) > kemAccountFileMaxBytes ||
				bytes.Contains(encoded, []byte("private")) {
				t.Fatal("account credential was not stored as a bounded JWE")
			}
			segments := bytes.Split(encoded, []byte{'.'})
			var segmentLengths []int
			for _, segment := range segments {
				segmentLengths = append(segmentLengths, len(segment))
			}
			if err := writeKEMAccountCredential(path, directory,
				accountURL, key, password); !os.IsExist(err) {
				t.Fatalf("existing account file was replaced: %v", err)
			}
			loaded, err := readKEMAccountCredential(path, directory, password)
			if err != nil || loaded.Key.Algorithm != algorithm ||
				loaded.AccountURL != accountURL {
				t.Fatalf("account JWE round trip: %v (segment lengths %v)", err, segmentLengths)
			}
			if _, err := readKEMAccountCredential(path, directory,
				[]byte("wrong-password")); err == nil {
				t.Fatal("wrong account password accepted")
			}
			if _, err := readKEMAccountCredential(path,
				"https://other.example.test/acme/directory", password); err == nil {
				t.Fatal("account file opened for another directory")
			}
		})
	}
}

func TestKEMAccountCredentialRejectsPlaintextAndOversize(t *testing.T) {
	const directory = "https://ca.example.test/acme/pop-acme/directory"
	path := filepath.Join(t.TempDir(), "account.jwe")
	if err := os.WriteFile(path, []byte(`{"version":1,"key":"private"}`),
		0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readKEMAccountCredential(path, directory,
		[]byte("password")); err == nil {
		t.Fatal("plaintext account credential accepted")
	}
	if err := os.WriteFile(path, bytes.Repeat([]byte{'x'},
		kemAccountFileMaxBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readKEMAccountCredential(path, directory,
		[]byte("password")); err == nil {
		t.Fatal("oversized account credential accepted")
	}
}

func TestKEMAccountCredentialURLBoundary(t *testing.T) {
	const directory = "https://ca.example.test/acme/directory"
	const prefix = "https://ca.example.test/account/"
	key, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("test-only-account-password")
	accountURL := prefix + strings.Repeat("a", kemAccountURLMaxBytes-len(prefix))
	path := filepath.Join(t.TempDir(), "max-url.jwe")
	if err := writeKEMAccountCredential(path, directory, accountURL,
		key, password); err != nil {
		t.Fatal(err)
	}
	if _, err := readKEMAccountCredential(path, directory, password); err != nil {
		t.Fatalf("account URL at policy boundary was refused: %v", err)
	}
	if err := writeKEMAccountCredential(filepath.Join(t.TempDir(),
		"too-long.jwe"), directory, accountURL+"a", key,
		password); err == nil {
		t.Fatal("account URL beyond policy boundary was accepted")
	}
}

func TestKEMAccountCredentialRejectsForeignJWEHeader(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
	}{
		{"wrong algorithm", `{"alg":"dir","enc":"A256GCM","cty":"application/vnd.bigfoot-acme-account+json","p2c":600000,"p2s":"AAAAAAAAAAAAAAAAAAAAAA"}`},
		{"wrong count", `{"alg":"PBES2-HS256+A128KW","enc":"A256GCM","cty":"application/vnd.bigfoot-acme-account+json","p2c":1,"p2s":"AAAAAAAAAAAAAAAAAAAAAA"}`},
		{"wrong salt", `{"alg":"PBES2-HS256+A128KW","enc":"A256GCM","cty":"application/vnd.bigfoot-acme-account+json","p2c":600000,"p2s":"AA"}`},
		{"duplicate algorithm", `{"alg":"PBES2-HS256+A128KW","alg":"PBES2-HS256+A128KW","enc":"A256GCM","cty":"application/vnd.bigfoot-acme-account+json","p2c":600000,"p2s":"AAAAAAAAAAAAAAAAAAAAAA"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateKEMAccountHeader([]byte(tc.header)); err == nil {
				t.Fatal("foreign account JWE header accepted")
			}
		})
	}
	// A JSON JWE and an encoded but unsigned object are not compact JWE.
	path := filepath.Join(t.TempDir(), "account.jwe")
	encoded := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"dir"}`))
	for _, content := range []string{`{"protected":"` + encoded + `"}`,
		strings.Join([]string{encoded, "", "", "", ""}, ".")} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readKEMAccountCredential(path,
			"https://ca.example.test/acme/directory", []byte("password")); err == nil {
			t.Fatal("malformed account JWE accepted")
		}
	}
}

func TestKEMAccountCreationRejectsInsecureDirectoryBeforeNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.jwe")
	if _, err := OpenOrCreateKEMACMEAccount(
		"http://ca.example.test/acme/directory", path, "", jose.ES256,
		nil); err == nil {
		t.Fatal("insecure ACME directory reached account creation")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("insecure directory created an account file: %v", err)
	}
}
