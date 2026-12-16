// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"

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

// writeKEMCertificateExclusive creates a certificate bundle only at an unused
// path. O_EXCL closes the race between the preflight check and ACME issuance.
func writeKEMCertificateExclusive(path string, chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return errors.New("ML-KEM certificate chain is empty")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	var writeErr error
	for _, certificate := range chain {
		if certificate == nil || len(certificate.Raw) == 0 {
			writeErr = errors.New("ML-KEM certificate chain contains an empty certificate")
			break
		}
		if err := pem.Encode(file, &pem.Block{
			Type: "CERTIFICATE", Bytes: certificate.Raw,
		}); err != nil {
			writeErr = err
			break
		}
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return errors.Join(writeErr, closeErr)
	}
	return nil
}
