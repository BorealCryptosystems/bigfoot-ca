package ca

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// readCompositeRoot selects a public root and its original encrypted key.
// The caller supplies the default CA password after the init prompt when a
// separate root-key password file was not selected.
func readCompositeRoot(certPath, keyPath, passwordPath string, maxBytes int64) (*pki.CompositeRootImport, error) {
	file, err := os.Open(certPath)
	if err != nil {
		return nil, err
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		_ = file.Close()
		return nil, errors.New("composite root exceeds the configured input limit")
	}
	encoded, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	if int64(len(encoded)) > maxBytes {
		return nil, errors.New("composite root exceeds the configured input limit")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("composite root must contain one certificate")
	}
	if _, err := composite.ParseCertificate(block.Bytes, utils.CompositeDERLimits(maxBytes)); err != nil {
		return nil, errors.New("composite root certificate is invalid")
	}
	imported := &pki.CompositeRootImport{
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
