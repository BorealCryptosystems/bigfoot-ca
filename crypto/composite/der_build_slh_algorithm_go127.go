//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func slhMLDSARequestedAlgorithm(parameters mldsa.Parameters,
	requested x509.SignatureAlgorithm,
) bool {
	if requested == x509.UnknownSignatureAlgorithm {
		return true
	}
	switch parameters {
	case mldsa.MLDSA44():
		return requested == x509.MLDSA44
	case mldsa.MLDSA65():
		return requested == x509.MLDSA65
	case mldsa.MLDSA87():
		return requested == x509.MLDSA87
	default:
		return false
	}
}
