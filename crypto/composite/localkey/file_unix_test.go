//go:build !windows

package localkey

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestUnixModeSymlinkAndFIFO(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	root := t.TempDir()
	path := filepath.Join(root, "key.pem")
	password := testPassword(t)
	spki, err := CreateEncrypted(path, composite.MLDSA44Ed25519, password)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("key mode: info=%v err=%v", info, err)
	}
	link := filepath.Join(root, "mounted.pem")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenEncrypted(link, composite.MLDSA44Ed25519, spki, password); err != nil {
		t.Fatalf("symlink to regular file: %v", err)
	}
	fifo := filepath.Join(root, "pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := OpenEncrypted(fifo, composite.MLDSA44Ed25519, spki, password)
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, ErrFormat) {
			t.Fatalf("FIFO: got %v, want format refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO blocked before regular-file validation")
	}
}

func TestUnixMountedKeyReplacementBindsExpectedSPKI(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	root := t.TempDir()
	password := testPassword(t)
	first := filepath.Join(root, "first.pem")
	second := filepath.Join(root, "second.pem")
	firstSPKI, err := CreateEncrypted(first, composite.MLDSA44Ed25519, password)
	if err != nil {
		t.Fatal(err)
	}
	secondSPKI, err := CreateEncrypted(second, composite.MLDSA44Ed25519, password)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "mounted.pem")
	if err := os.Symlink(first, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenEncrypted(link, composite.MLDSA44Ed25519, firstSPKI, password); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(second, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenEncrypted(link, composite.MLDSA44Ed25519, firstSPKI, password); err != ErrSecretOrKey {
		t.Fatalf("replaced mounted key accepted under previous SPKI: %v", err)
	}
	if _, err := OpenEncrypted(link, composite.MLDSA44Ed25519, secondSPKI, password); err != nil {
		t.Fatalf("replacement key refused under its own SPKI: %v", err)
	}
}
