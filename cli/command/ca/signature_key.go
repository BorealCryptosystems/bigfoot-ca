// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// A replacement is recoverable even if the CA signs and its response is
// lost. For an in-place rekey keep the current key until verification.
type signatureKey struct {
	path, target string
	original     os.FileInfo
	digest       [sha256.Size]byte
	limit        int64
}

func stageSignatureKey(target string, key any, password []byte, limit int64, replace bool) (*signatureKey, error) {
	signer, ok := key.(crypto.Signer)
	if !ok || len(password) == 0 || limit <= 0 {
		return nil, errors.New("subject key requires a signer and nonempty password")
	}
	block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil || block == nil || block.Type != "ENCRYPTED PRIVATE KEY" && !x509.IsEncryptedPEMBlock(block) {
		return nil, errors.New("subject key encryption failed")
	}
	data := pem.EncodeToMemory(block)
	if len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("encrypted key exceeds size limit")
	}
	s := &signatureKey{path: target, target: target, limit: limit, digest: sha256.Sum256(data)}
	if replace {
		s.original, err = os.Lstat(target)
		if err != nil || !s.original.Mode().IsRegular() {
			return nil, errors.New("rekey expects an existing regular file")
		}
		file, err := os.CreateTemp(filepath.Dir(target), ".bigfoot-rekey-*.key")
		if err != nil {
			return nil, err
		}
		s.path = file.Name()
		_, writeErr := file.Write(data)
		if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
			return nil, err
		}
	} else if err := writeSLHACMEOutput(target, data); err != nil {
		return nil, err
	}
	encoded, err := slhReadLimited(s.path, limit)
	if err != nil || !bytes.Equal(encoded, data) {
		return nil, errors.New("cannot reread the encrypted subject key")
	}
	parsed, err := pemutil.Parse(encoded, pemutil.WithPassword(password))
	reopened, isSigner := parsed.(crypto.Signer)
	public, comparable := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if err != nil || !isSigner || !comparable || !public.Equal(reopened.Public()) {
		return nil, errors.New("encrypted subject key check failed")
	}
	return s, nil
}

func (s *signatureKey) install() error {
	info, err := os.Lstat(s.path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("replacement key is unavailable")
	}
	data, err := slhReadLimited(s.path, s.limit)
	if err != nil || sha256.Sum256(data) != s.digest {
		return errors.New("replacement key changed")
	}
	if s.original == nil {
		return nil
	}
	current, err := os.Lstat(s.target)
	if err != nil || !os.SameFile(current, s.original) {
		return errors.New("original key file changed during rekey")
	}
	return os.Rename(s.path, s.target)
}
