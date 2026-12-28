// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func issuerParseDigest(value string) (registry.Digest, error) {
	var digest registry.Digest
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != len(digest) || hex.EncodeToString(decoded) != value {
		return digest, errors.New("issuer: expected a lowercase SHA-256 reference")
	}
	copy(digest[:], decoded)
	if digest == (registry.Digest{}) {
		return digest, errors.New("issuer: empty SHA-256 reference")
	}
	return digest, nil
}

// Keep diagnostics independent of file contents and paths. A mistyped public
// input may actually contain a secret. Ancestors remain operator-controlled.
func issuerReadFile(path string, limit int64) ([]byte, error) {
	prior, err := os.Lstat(path)
	if err != nil || !prior.Mode().IsRegular() || prior.Size() < 1 || prior.Size() > limit {
		return nil, errors.New("issuer: input must be a bounded regular file")
	}
	f, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, errors.New("issuer: cannot open input")
	}
	info, statErr := f.Stat()
	var raw []byte
	var readErr error
	if statErr != nil || !os.SameFile(prior, info) || !info.Mode().IsRegular() {
		readErr = errors.New("issuer: input changed while opening")
	} else {
		raw, readErr = io.ReadAll(io.LimitReader(f, limit+1))
		if readErr != nil || len(raw) == 0 || int64(len(raw)) > limit {
			readErr = errors.New("issuer: unreadable or oversized input")
		}
	}
	var closeErr error
	if f.Close() != nil {
		closeErr = errors.New("issuer: cannot close input")
	}
	if err := errors.Join(readErr, closeErr); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

func issuerReadCertificates(path string, maximum int) ([][]byte, error) {
	raw, err := issuerReadFile(path, composite.MaxTransportPEMBundleBytes)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var certificates [][]byte
	remaining := bytes.TrimSpace(raw)
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	for len(remaining) != 0 {
		if len(certificates) >= maximum || !bytes.HasPrefix(remaining, []byte(begin)) {
			return nil, errors.New("issuer: expected only certificate PEM blocks within the chain limit")
		}
		boundary := bytes.Index(remaining, []byte(end))
		if boundary < 0 {
			return nil, errors.New("issuer: malformed certificate PEM")
		}
		boundary += len(end)
		part := remaining[:boundary]
		// pem.Decode otherwise skips a malformed block before a valid one.
		if bytes.Count(part, []byte(begin)) != 1 {
			return nil, errors.New("issuer: malformed certificate PEM")
		}
		block, rest := pem.Decode(part)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 || len(block.Bytes) == 0 {
			return nil, errors.New("issuer: malformed certificate PEM")
		}
		certificates = append(certificates, block.Bytes)
		remaining = bytes.TrimSpace(remaining[boundary:])
	}
	if len(certificates) == 0 || composite.CheckTransportChain(certificates) != nil {
		return nil, errors.New("issuer: empty or oversized certificate chain")
	}
	return certificates, nil
}
