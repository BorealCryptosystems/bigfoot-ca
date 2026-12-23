// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package utils

import "crypto/x509"

// MixedMLDSA detects the classical/ML-DSA boundary even when crypto/x509
// natively understands both algorithms.
func MixedMLDSA(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	switch c.SignatureAlgorithm {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return c.PublicKeyAlgorithm != x509.MLDSA
	default:
		return c.PublicKeyAlgorithm == x509.MLDSA
	}
}
