//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const maxPQModuleBytes = 256 << 20

// verifyPQModule pins the module file named by privileged KMS
// configuration. It returns a canonical path for dlopen. Files writable
// by an attacker remain outside this process's trust boundary.
func verifyPQModule(path string, expected []byte) (string, error) {
	if !filepath.IsAbs(path) || len(expected) != sha256.Size {
		return "", errors.New("PKCS#11 PQ module path and SHA-256 pin are required")
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", errors.New("cannot resolve PKCS#11 PQ module")
	}
	file, err := os.Open(canonical)
	if err != nil {
		return "", errors.New("cannot open PKCS#11 PQ module")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPQModuleBytes {
		return "", errors.New("invalid PKCS#11 PQ module file")
	}
	hasher := sha256.New()
	count, err := io.CopyN(hasher, file, info.Size()+1)
	if err != io.EOF || count != info.Size() {
		return "", errors.New("PKCS#11 PQ module changed during hashing")
	}
	current, err := os.Stat(canonical)
	if err != nil || !os.SameFile(info, current) || current.Size() != info.Size() ||
		!current.ModTime().Equal(info.ModTime()) {
		return "", errors.New("PKCS#11 PQ module changed during hashing")
	}
	if !bytes.Equal(hasher.Sum(nil), expected) {
		return "", errors.New("PKCS#11 PQ module fingerprint mismatch")
	}
	return canonical, nil
}
