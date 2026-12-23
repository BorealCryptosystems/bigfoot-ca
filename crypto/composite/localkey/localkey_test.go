package localkey

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func testPassword(t *testing.T) []byte {
	t.Helper()
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	return password
}

func TestCreateOpenSignAllProfiles(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range composite.Profiles() {
		if !profile.Available() {
			if _, err := composite.Generate(profile); err == nil {
				t.Fatal("unavailable software profile accepted")
			}
			continue
		}
		t.Run(profileName(profile), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.pem")
			password := testPassword(t)
			spki, err := CreateEncrypted(path, profile, password)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(encoded) > maxPEMBytes || !bytes.HasPrefix(encoded, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
				t.Fatal("private key is not stored in the expected encrypted format")
			}
			if _, err := encryptedBlock(encoded); err != nil {
				t.Fatal(err)
			}
			signer, err := OpenEncrypted(path, profile, spki, password)
			if err != nil {
				t.Fatal(err)
			}
			local, err := ParseEncrypted(encoded, password)
			if err != nil || local.Profile() != profile || !bytes.Equal(local.PublicKey().Bytes(), signer.PublicKey().Bytes()) {
				t.Fatal("local identity mismatch", err)
			}
			message := []byte("local composite signing round trip")
			signature, err := signer.Sign(message, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := composite.Verify(signer.PublicKey(), message, signature, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := CreateEncrypted(path, profile, password); !errors.Is(err, os.ErrExist) {
				t.Fatalf("overwrite: got %v, want os.ErrExist", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(encoded, after) {
				t.Fatal("existing encrypted key changed")
			}
		})
	}
}

func TestOpenRejectsSecretsAndIdentity(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	password := testPassword(t)
	spki, err := CreateEncrypted(path, composite.MLDSA44Ed25519, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenEncrypted(path, composite.MLDSA44Ed25519, spki, nil); !errors.Is(err, ErrPassword) {
		t.Fatalf("missing password: %v", err)
	}
	wrongPassword := testPassword(t)
	_, passwordErr := OpenEncrypted(path, composite.MLDSA44Ed25519, spki, wrongPassword)
	if !errors.Is(passwordErr, ErrSecretOrKey) {
		t.Fatalf("wrong password: %v", passwordErr)
	}
	otherPath := filepath.Join(t.TempDir(), "other.pem")
	otherSPKI, err := CreateEncrypted(otherPath, composite.MLDSA44Ed25519, password)
	if err != nil {
		t.Fatal(err)
	}
	_, identityErr := OpenEncrypted(path, composite.MLDSA44Ed25519, otherSPKI, password)
	if identityErr != passwordErr {
		t.Fatalf("identity and password errors differ: %v, %v", identityErr, passwordErr)
	}
	if _, err := OpenEncrypted(path, composite.MLDSA65P256, spki, password); !errors.Is(err, composite.ErrKey) {
		t.Fatalf("wrong profile: %v", err)
	}
}

func TestCreateRequiresPasswordBeforeFileAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	_, err := CreateEncrypted(path, composite.MLDSA44Ed25519, nil)
	if !errors.Is(err, ErrPassword) {
		t.Fatalf("missing password: got %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("creation touched path: %v", err)
	}
}

func TestConcurrentSignAndContextRefusal(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	password := testPassword(t)
	spki, err := CreateEncrypted(path, composite.MLDSA44Ed25519, password)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := OpenEncrypted(path, composite.MLDSA44Ed25519, spki, password)
	if err != nil {
		t.Fatal(err)
	}
	if signature, err := signer.Sign([]byte("message"), make([]byte, 256)); !errors.Is(err, composite.ErrContext) || signature != nil {
		t.Fatalf("oversized context: signature=%v err=%v", signature, err)
	}
	var wait sync.WaitGroup
	results := make(chan error, 16)
	for range 16 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			message := []byte("concurrent composite signature")
			signature, err := signer.Sign(message, nil)
			if err == nil {
				err = composite.Verify(signer.PublicKey(), message, signature, nil)
			}
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenRejectsMalformedInputBeforeKDF(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	password := testPassword(t)
	spki, err := CreateEncrypted(path, composite.MLDSA44Ed25519, password)
	if err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(good)
	if block == nil {
		t.Fatal("missing PEM block")
	}
	iteration := []byte{0x02, 0x03, 0x09, 0x27, 0xc0}
	index := bytes.Index(block.Bytes, iteration)
	if index < 0 {
		t.Fatal("PBKDF2 iteration count not found")
	}
	mutatedDER := append([]byte(nil), block.Bytes...)
	mutatedDER[index+4]++
	aesOID := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a}
	aesIndex := bytes.Index(block.Bytes, aesOID)
	if aesIndex < 0 {
		t.Fatal("AES-256-CBC OID not found")
	}
	mutatedAlgorithm := append([]byte(nil), block.Bytes...)
	mutatedAlgorithm[aesIndex+len(aesOID)-1]--
	prfOID := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09}
	prfIndex := bytes.Index(block.Bytes, prfOID)
	if prfIndex < 0 || prfIndex+len(prfOID)+2 > len(block.Bytes) ||
		!bytes.Equal(block.Bytes[prfIndex+len(prfOID):prfIndex+len(prfOID)+2], []byte{0x05, 0x00}) {
		t.Fatal("HMAC-SHA256 PRF with NULL parameters not found")
	}
	mutatedPRF := append([]byte(nil), block.Bytes...)
	mutatedPRF[prfIndex+len(prfOID)-1]--
	mutatedNULL := append([]byte(nil), block.Bytes...)
	mutatedNULL[prfIndex+len(prfOID)] = 0x04
	mutatedCiphertext := append([]byte(nil), block.Bytes...)
	mutatedCiphertext[len(mutatedCiphertext)-1] ^= 0x7f
	for name, input := range map[string][]byte{
		"clear-header":       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"prefix":             append([]byte("x"), good...),
		"suffix":             append(append([]byte(nil), good...), 'x'),
		"second-block":       append(append([]byte(nil), good...), good...),
		"iterations":         pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: mutatedDER}),
		"cipher-algorithm":   pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: mutatedAlgorithm}),
		"prf-algorithm":      pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: mutatedPRF}),
		"prf-parameters":     pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: mutatedNULL}),
		"oversized":          bytes.Repeat([]byte{'x'}, maxPEMBytes+1),
		"noncanonical-lines": bytes.ReplaceAll(good, []byte{'\n'}, []byte{'\r', '\n'}),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, input, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenEncrypted(path, composite.MLDSA44Ed25519, spki, password); !errors.Is(err, ErrFormat) {
				t.Fatalf("got %v, want format refusal", err)
			}
		})
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: mutatedCiphertext}), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = OpenEncrypted(path, composite.MLDSA44Ed25519, spki, password)
	if err != ErrSecretOrKey {
		t.Fatalf("corrupted ciphertext: got %v, want uniform private error", err)
	}
}

func TestUnavailableToolchainRefusesBeforeFileAccess(t *testing.T) {
	if mldsa.Supported {
		t.Skip("requires a Go 1.26 build")
	}
	path := filepath.Join(t.TempDir(), "missing.pem")
	password := testPassword(t)
	_, err := CreateEncrypted(path, composite.MLDSA44Ed25519, password)
	var unavailable *capability.Error
	if !errors.As(err, &unavailable) || unavailable.Code != capability.ToolchainCode {
		t.Fatalf("create: got %v, want toolchain refusal", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("create touched path: %v", statErr)
	}
	_, err = OpenEncrypted(path, composite.MLDSA44Ed25519, nil, password)
	if !errors.As(err, &unavailable) || unavailable.Code != capability.ToolchainCode {
		t.Fatalf("open: got %v, want toolchain refusal", err)
	}
}

func profileName(profile composite.Profile) string {
	name, err := profile.Name()
	if err != nil {
		return "invalid"
	}
	return name
}
