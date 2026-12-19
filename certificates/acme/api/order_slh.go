// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/x509"
	"encoding/base64"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

const maxACMESLHCSRBytes = 1 << 20

var acmeSLHCSRLimits = composite.DERLimits{
	MaxBytes:    maxACMESLHCSRBytes,
	MaxDepth:    32,
	MaxElements: 10000,
}

// ValidateSLH verifies the signed CSR under the ACME SLH DER bounds. The
// projected CSR is only for ACME identifier and template checks; issuance
// must use slhRequest, which retains the exact signed DER.
func (f *FinalizeRequest) ValidateSLH(issuerProfile string) error {
	if f == nil {
		return acme.NewError(acme.ErrorMalformedType, "finalize request is absent")
	}
	f.csr = nil
	f.slhRequest = casapi.X509Request{}
	encoded := strings.TrimRight(f.CSR, "=")
	if len(encoded) > base64.RawURLEncoding.EncodedLen(maxACMESLHCSRBytes) {
		return acme.NewError(acme.ErrorBadCSRType, "SLH CSR exceeds the ACME DER limit")
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return acme.WrapError(acme.ErrorMalformedType, err, "error base64url decoding csr")
	}
	request, err := casapi.ParseSLHRequest(csrDER, acmeSLHCSRLimits)
	if err != nil {
		return acme.WrapError(acme.ErrorBadCSRType, err, "invalid SLH csr")
	}
	typed, err := request.SLH()
	if err != nil || typed == nil || typed.PublicKey() == nil ||
		typed.PublicKey().Profile().String() != issuerProfile {
		return acme.NewError(acme.ErrorBadCSRType, "SLH csr does not match issuer profile")
	}
	projection, err := typed.Metadata()
	if err != nil {
		return acme.WrapError(acme.ErrorBadCSRType, err, "invalid SLH csr metadata")
	}
	projection.PublicKey = typed.PublicKey()
	projection.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
	f.csr = projection
	f.slhRequest = request
	return nil
}
