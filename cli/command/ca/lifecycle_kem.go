// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func kemLifecycleInput(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false, nil
	}
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	probe, err := io.ReadAll(io.LimitReader(file,
		int64(composite.MaxTransportPEMObjectBytes)+1))
	if err != nil {
		return false, err
	}
	block, _ := pem.Decode(probe)
	if block == nil || block.Type != "CERTIFICATE" {
		return false, nil
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, nil
	}
	if _, err := mlkem.ParseSPKI(leaf.RawSubjectPublicKeyInfo); err != nil {
		return false, nil
	}
	if info.Size() > int64(composite.MaxTransportPEMBundleBytes) {
		return true, errors.New("ML-KEM certificate bundle exceeds the transport-sized PEM limit")
	}
	return true, nil
}
