// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// readSLHRoot reads only the public certificate. The existing encrypted
// private key remains at its original path and is opened by the PKI builder.
func readSLHRoot(certPath, keyPath, passwordPath string,
	maxBytes int64,
) (*pki.SLHRootImport, error) {
	if maxBytes <= 0 || keyPath == "" {
		return nil, errors.New("SLH root input or key path is missing")
	}
	file, err := fileutil.OpenRegularReadOnly(certPath)
	if err != nil {
		return nil, err
	}
	encoded, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	if int64(len(encoded)) > maxBytes {
		return nil, errors.New("SLH root exceeds --slh-max-bytes")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("SLH root must contain one certificate")
	}
	if _, err := composite.ParseSLHCertificate(block.Bytes,
		utils.SLHDERLimits(maxBytes)); err != nil {
		return nil, errors.New("SLH root certificate is invalid")
	}
	imported := &pki.SLHRootImport{
		CertificateDER: block.Bytes,
		KeyPath:        keyPath,
	}
	if passwordPath != "" {
		imported.Password, err = utils.ReadPasswordFromFile(passwordPath)
		if err != nil {
			return nil, err
		}
	}
	return imported, nil
}
