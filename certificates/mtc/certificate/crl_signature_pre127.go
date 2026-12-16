// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package certificate

import (
	"crypto/x509"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// Go 1.26 cannot verify an ML-DSA-signed CRL. Refuse the required check.
func checkCRLSignature(_ *x509.RevocationList, _ *mldsa.PublicKey) bool {
	return false
}
