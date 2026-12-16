// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cryptoutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// slhOfflineIssuerSigner bounds local issuer files on the new SLH CLI path.
// The existing KMS plugin path remains selected when name is not a file.
// Locally stored SLH keys must be encrypted; inherited classical key formats
// retain their existing pemutil parsing behavior.
func slhOfflineIssuerSigner(kmsURI, name, passwordPath string,
	maxBytes int64,
) (crypto.Signer, error) {
	if slhKMSKeyURI(name) {
		return cryptoutil.CreateSigner(kmsURI, name)
	}
	if _, err := os.Lstat(name); err != nil {
		if errors.Is(err, os.ErrNotExist) && kmsURI != "" &&
			!filepath.IsAbs(name) {
			return cryptoutil.CreateSigner(kmsURI, name)
		}
		return nil, errors.New("SLH issuer key is unavailable")
	}
	if _, err := os.Stat(name); err != nil {
		return nil, errors.New("SLH issuer key target is unavailable")
	}
	encoded, err := readSLHLimited(name, maxBytes)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	options := []pemutil.Options{pemutil.WithFilename(name)}
	if passwordPath != "" {
		password, err := slhOfflinePassword(passwordPath, maxBytes)
		if err != nil {
			return nil, err
		}
		defer clear(password)
		options = append(options, pemutil.WithPassword(password))
	}
	parsed, err := pemutil.Parse(encoded, options...)
	if err != nil {
		return nil, err
	}
	return slhValidateIssuerSignerEncoding(parsed, encoded)
}

func slhValidateIssuerSignerEncoding(parsed any, encoded []byte) (crypto.Signer, error) {
	if _, ok := parsed.(*slhdsa.PrivateKey); ok {
		block, rest := pem.Decode(encoded)
		if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" ||
			len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("local SLH issuer key requires one encrypted PKCS#8 block")
		}
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("issuer file does not contain a signing key")
	}
	return signer, nil
}

func slhKMSKeyURI(name string) bool {
	if filepath.IsAbs(name) {
		return false
	}
	typ, err := kms.TypeOf(name)
	return err == nil && typ != apiv1.DefaultKMS
}
