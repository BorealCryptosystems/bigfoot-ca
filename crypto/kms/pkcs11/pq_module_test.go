//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/pkcs11"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/ThalesGroup/crypto11"
)

func TestPQModulePin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "module.bin")
	data := []byte("test module bytes, never loaded")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if got, err := verifyPQModule(path, digest[:]); err != nil || got != path {
		t.Fatalf("matching module fingerprint refused: %q, %v", got, err)
	}
	for _, input := range []struct {
		path   string
		digest []byte
	}{
		{"relative.so", digest[:]},
		{path, nil},
		{path, make([]byte, sha256.Size)},
		{filepath.Dir(path), digest[:]},
	} {
		if _, err := verifyPQModule(input.path, input.digest); err == nil {
			t.Fatalf("invalid module pin accepted: %q", input.path)
		}
	}
	if err := os.WriteFile(path, []byte("replaced"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPQModule(path, digest[:]); err == nil {
		t.Fatal("replaced module matched old fingerprint")
	}
}

func TestNewPQModulePinPrecedesConfigure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "module.bin")
	if err := os.WriteFile(path, []byte("test bytes, not loaded"), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("test bytes, not loaded"))
	original := p11Configure
	t.Cleanup(func() { p11Configure = original })
	called := false
	p11Configure = func(*crypto11.Config) (P11, error) {
		called = true
		return nil, errors.New("configure blocked by test")
	}
	uri := "pkcs11:module-path=" + path + ";module-sha256=" +
		hex.EncodeToString(digest[:]) + ";token=lab"
	if _, err := New(context.Background(), apiv1.Options{URI: uri}); err == nil || !called {
		t.Fatalf("matching pin did not reach configure: %v", err)
	}
	called = false
	wrong := "pkcs11:module-path=" + path + ";module-sha256=" +
		hex.EncodeToString(make([]byte, sha256.Size)) + ";token=lab"
	if _, err := New(context.Background(), apiv1.Options{URI: wrong}); err == nil || called {
		t.Fatalf("wrong pin reached module configure: %v", err)
	}
}

func TestPQModulePinCheckedBeforeEverySession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "module.bin")
	data := []byte("pinned boundary module")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	token := newBoundaryToken()
	backend := &pqBackend{
		path: path, moduleDigest: digest[:], tokenLabel: "lab",
		operationTimeout: time.Minute,
		openModule:       func(string) pqCryptoki { return token },
	}
	if err := backend.withSession(false, func(_ pqCryptoki, _ pkcs11.SessionHandle) error {
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := backend.withSession(false, func(_ pqCryptoki, _ pkcs11.SessionHandle) error {
		called = true
		return nil
	}); err == nil || called {
		t.Fatalf("changed module reached an existing Cryptoki handle: %v", err)
	}
	backend.close()
}

func TestNewRefusesQuarantinedModuleBeforeConfigure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "module.bin")
	data := []byte("module quarantined after native timeout")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	quarantinePQModule(canonical, digest[:])
	original := p11Configure
	t.Cleanup(func() { p11Configure = original })
	called := false
	p11Configure = func(*crypto11.Config) (P11, error) {
		called = true
		return nil, errors.New("should not load quarantined module")
	}
	moduleURI := "pkcs11:module-path=" + path + ";module-sha256=" +
		hex.EncodeToString(digest[:]) + ";token=lab;sign-timeout=1s"
	if _, err := New(context.Background(), apiv1.Options{URI: moduleURI}); err == nil || called {
		t.Fatalf("quarantined module was configured: %v", err)
	}
	unpinnedURI := "pkcs11:module-path=" + path + ";token=lab"
	if _, err := New(context.Background(), apiv1.Options{URI: unpinnedURI}); err == nil || called {
		t.Fatalf("unpinned same-path module was configured: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "copied-module.bin")
	if err := os.WriteFile(alias, data, 0600); err != nil {
		t.Fatal(err)
	}
	aliasURI := "pkcs11:module-path=" + alias + ";module-sha256=" +
		hex.EncodeToString(digest[:]) + ";token=lab;sign-timeout=1s"
	if _, err := New(context.Background(), apiv1.Options{URI: aliasURI}); err == nil || called {
		t.Fatalf("copied quarantined module was configured: %v", err)
	}
}

func TestUnpinnedSisterCloseUsesCanonicalModulePath(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "module.bin")
	if err := os.WriteFile(path, []byte("module bytes, never loaded"), 0600); err != nil {
		t.Fatal(err)
	}
	aliasDirectory := filepath.Join(directory, "alias")
	if err := os.Mkdir(aliasDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	alias := aliasDirectory + string(os.PathSeparator) + ".." +
		string(os.PathSeparator) + "module.bin"
	if alias == path {
		t.Fatal("test did not preserve a noncanonical module spelling")
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	original := p11Configure
	t.Cleanup(func() { p11Configure = original })
	p11 := &closeRecordingP11{}
	p11Configure = func(config *crypto11.Config) (P11, error) {
		if config.Path != canonical {
			t.Fatalf("crypto11 path not canonical: %q", config.Path)
		}
		return p11, nil
	}
	manager, err := New(context.Background(), apiv1.Options{
		URI: "pkcs11:module-path=" + alias + ";token=lab",
	})
	if err != nil {
		t.Fatal(err)
	}
	if manager.pq.path != canonical {
		t.Fatalf("backend path not canonical: %q", manager.pq.path)
	}
	quarantinePQModule(canonical, nil)
	if err := manager.Close(); err == nil || p11.called {
		t.Fatalf("unpinned sister finalized quarantined module: %v", err)
	}
}
