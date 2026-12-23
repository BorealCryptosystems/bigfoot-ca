// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func readKEMCertificateBundle(path string) (certificates []*x509.Certificate,
	result error,
) {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() ||
		info.Size() > int64(composite.MaxTransportPEMBundleBytes) {
		return nil, errors.New("ML-KEM certificate bundle is not a bounded regular file")
	}
	encoded, err := io.ReadAll(io.LimitReader(file,
		int64(composite.MaxTransportPEMBundleBytes)+1))
	if err != nil || len(encoded) > composite.MaxTransportPEMBundleBytes {
		return nil, errors.New("ML-KEM certificate bundle exceeds its read limit")
	}
	certificates, err = pemutil.ParseCertificateBundle(encoded)
	if err != nil || len(certificates) == 0 {
		return nil, errors.New("ML-KEM certificate bundle is invalid")
	}
	return certificates, nil
}

// Publish only a complete bundle. Link is atomic and never replaces an
// existing destination, including when two readers recover the same order.
func writeKEMCertificateExclusive(path string, chain []*x509.Certificate) (result error) {
	if len(chain) == 0 {
		return errors.New("KEM certificate chain is empty")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".bigfoot-cert-*")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(file.Name())) }()
	for _, cert := range chain {
		if cert == nil || len(cert.Raw) == 0 {
			return errors.Join(errors.New("empty KEM certificate"), file.Close())
		}
		if err := pem.Encode(file, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return errors.Join(err, file.Close())
		}
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Link(file.Name(), path)
}
