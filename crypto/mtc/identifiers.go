// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package mtc holds protocol identifiers shared by MTC certificate validation
// and the cryptographic path checker.
package mtc

import "encoding/asn1"

// CertificationAuthoritySHA256OID is the critical CA capability extension
// id-pe-mtcCertificationAuthority-SHA256 from MTC -09, section 5.5. A fresh
// slice prevents a consumer from changing another consumer's identifier.
func CertificationAuthoritySHA256OID() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}
}
