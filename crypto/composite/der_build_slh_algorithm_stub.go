//go:build !go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func slhMLDSARequestedAlgorithm(_ mldsa.Parameters,
	requested x509.SignatureAlgorithm,
) bool {
	return requested == x509.UnknownSignatureAlgorithm
}
