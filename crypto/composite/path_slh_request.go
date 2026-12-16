// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhx509"
)

// ErrSLHRequest means a bounded PKCS#10 request did not prove possession of
// its exact RFC 9909 subject key. It does not indicate authorization to issue.
var ErrSLHRequest = errors.New("invalid SLH-DSA certificate request")

// ParseSLHCertificateRequest validates the complete DER under per-object
// byte, depth and element limits, then verifies the request signature with
// the signed SPKI and exact RFC 9909 profile. Authorization remains with CA.
func ParseSLHCertificateRequest(der []byte, limits DERLimits) (*slhx509.Request, error) {
	if validateDER(der, limits) != nil {
		return nil, ErrSLHRequest
	}
	request, err := slhx509.ParseRequest(der, limits.MaxBytes)
	if err != nil || request.VerifySignature() != nil {
		return nil, ErrSLHRequest
	}
	return request, nil
}
