package localkey

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestLocalProfileRefusalsAndSingleFile(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	for _, profile := range composite.Profiles() {
		if !profile.Available() {
			if _, err := composite.Generate(profile); err == nil {
				t.Fatal("unavailable software profile accepted")
			}
			continue
		}
		t.Run(profileName(profile), func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "issuer.pem")
			password := testPassword(t)
			spki, err := CreateEncrypted(path, profile, password)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 1 || entries[0].Name() != "issuer.pem" {
				t.Fatalf("creation wrote unexpected persistent files: %v, %v", entries, err)
			}
			if _, err := OpenEncrypted(path, profile, spki, nil); !errors.Is(err, ErrPassword) {
				t.Fatalf("missing password: %v", err)
			}
			if _, err := OpenEncrypted(path, profile, spki, []byte("wrong")); err != ErrSecretOrKey {
				t.Fatalf("wrong password: %v", err)
			}
			other, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			otherPublic, err := other.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			otherSPKI, err := composite.MarshalSubjectPublicKeyInfo(otherPublic, publicLimits)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenEncrypted(path, profile, otherSPKI, password); err != ErrSecretOrKey {
				t.Fatalf("wrong identity: %v", err)
			}
			// Windows CreateFile rejects a directory before the handle can be
			// inspected. Unix opens it and rejects the non-regular file at Stat.
			signer, err := OpenEncrypted(root, profile, spki, password)
			directoryDenied := runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission)
			if signer != nil || (!errors.Is(err, ErrFormat) && !directoryDenied) {
				t.Fatalf("expected directory refusal without a signer, got %v", err)
			}
			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(encoded)
			if block == nil {
				t.Fatal("missing encrypted PEM block")
			}
			iteration := []byte{0x02, 0x03, 0x09, 0x27, 0xc0}
			index := bytes.Index(block.Bytes, iteration)
			if index < 0 {
				t.Fatal("expected PBKDF2 iteration count absent")
			}
			mutated := append([]byte(nil), block.Bytes...)
			mutated[index+len(iteration)-1]++
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
				Type: block.Type, Bytes: mutated,
			}), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenEncrypted(path, profile, spki, password); !errors.Is(err, ErrFormat) {
				t.Fatalf("noncanonical KDF accepted: %v", err)
			}
		})
	}
}
