// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// HasSLHRequestKey reads only the subject key OID for dispatch. It never
// authenticates the DER. An indicated SLH request must pass ParseSLHRequest.
func HasSLHRequestKey(der []byte) bool {
	_, err := slhdsa.ProfileByOID(signatureRequestOID(der))
	return err == nil
}

// HasCompositeRequestKey recognizes even unsupported RFC 10073 keys so a
// failed verification cannot select a different proof mechanism.
func HasCompositeRequestKey(der []byte) bool {
	return composite.IsRFC10073OID(signatureRequestOID(der))
}

func signatureRequestOID(der []byte) asn1.ObjectIdentifier {
	data := cryptobyte.String(der)
	var outer, info, spki, alg cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !data.ReadASN1(&outer, cbasn1.SEQUENCE) ||
		!outer.ReadASN1(&info, cbasn1.SEQUENCE) ||
		!info.SkipASN1(cbasn1.INTEGER) || !info.SkipASN1(cbasn1.SEQUENCE) ||
		!info.ReadASN1(&spki, cbasn1.SEQUENCE) || !spki.ReadASN1(&alg, cbasn1.SEQUENCE) ||
		!alg.ReadASN1ObjectIdentifier(&oid) {
		return nil
	}
	return oid
}

// ParseNativeOrSLHRequest verifies exactly one PKCS#10 proof under its
// subject algorithm. Failure of that algorithm is terminal.
func ParseNativeOrSLHRequest(der []byte, limits composite.DERLimits) (X509Request, error) {
	if len(der) == 0 || len(der) > limits.MaxBytes {
		return X509Request{}, ErrX509Variant
	}
	if HasSLHRequestKey(der) {
		return ParseSLHRequest(der, limits)
	}
	return ParseClassicRequest(der)
}
