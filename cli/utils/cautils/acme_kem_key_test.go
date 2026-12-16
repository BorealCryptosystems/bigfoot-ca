// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestKEMIssuanceRefusesExistingOutputsWithForce(t *testing.T) {
	directory := t.TempDir()
	for _, existing := range []string{"leaf.crt", "leaf.key"} {
		certificate := filepath.Join(directory, "leaf.crt")
		key := filepath.Join(directory, "leaf.key")
		path := filepath.Join(directory, existing)
		original := []byte("existing credential")
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Fatal(err)
		}
		flags := flag.NewFlagSet("kem-create", flag.ContinueOnError)
		flags.Bool("force", true, "")
		flags.String("password-file", filepath.Join(directory, "key-password"), "")
		flags.String("acme-account-file", filepath.Join(directory, "account.jwe"), "")
		if err := flags.Parse([]string{"example.test", certificate, key}); err != nil {
			t.Fatal(err)
		}
		ctx := cli.NewContext(cli.NewApp(), flags, nil)
		if err := ACMEKEMCreateCertFlow(ctx, mlkem.MLKEM512, "acme"); !errors.Is(err, os.ErrExist) {
			t.Fatalf("existing ML-KEM output was not refused: %v", err)
		}
		stored, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(stored, original) {
			t.Fatalf("existing ML-KEM output changed: %v", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWriteEncryptedKEMKeyDoesNotOverwrite(t *testing.T) {
	key, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil || block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatalf("encrypted key serialization: %v", err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	original := []byte("existing file must remain intact")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeEncryptedKEMKey(path, block); !os.IsExist(err) {
		t.Fatalf("existing key was not refused: %v", err)
	}
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, original) {
		t.Fatalf("existing key changed after refusal: %v", err)
	}
	newPath := filepath.Join(t.TempDir(), "new-key.pem")
	if err := writeEncryptedKEMKey(newPath, block); err != nil {
		t.Fatal(err)
	}
	stored, err = os.ReadFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	decoded, rest := pem.Decode(stored)
	if decoded == nil || len(rest) != 0 || decoded.Type != "ENCRYPTED PRIVATE KEY" ||
		!bytes.Equal(decoded.Bytes, block.Bytes) {
		t.Fatal("new key file did not contain the encrypted PKCS#8 key")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(newPath)
		if err != nil || info.Mode().Perm()&^0o600 != 0 {
			t.Fatalf("new key permissions exceed 0600: %v", err)
		}
	}
}

func TestWriteEncryptedKEMKeyRejectsSymlink(t *testing.T) {
	key, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "target.pem")
	link := filepath.Join(root, "link.pem")
	original := []byte("untouched target")
	if err := os.WriteFile(target, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := writeEncryptedKEMKey(link, block); err == nil {
		t.Fatal("key writer followed a symbolic link")
	}
	stored, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(stored, original) {
		t.Fatalf("symbolic link target changed: %v", err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := writeEncryptedKEMKey(link, block); err == nil {
		t.Fatal("key writer followed a dangling symbolic link")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("dangling target was created: %v", err)
	}
}
