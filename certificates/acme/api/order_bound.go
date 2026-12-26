// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/base64"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// A bound order selects its issuer independently of the CSR's signature
// family. Verify the signed DER here; issuer and subject policy are enforced
// again after rendering under the order's immutable assignment.
func (f *FinalizeRequest) validateBoundRequest() error {
	if f == nil {
		return acme.NewError(acme.ErrorMalformedType, "finalize request is absent")
	}
	f.csr = nil
	f.signatureRequest = casapi.X509Request{}
	encoded := strings.TrimRight(f.CSR, "=")
	if len(encoded) > base64.RawURLEncoding.EncodedLen(composite.MaxTransportChainDERBytes) {
		return acme.NewError(acme.ErrorBadCSRType, "CSR exceeds the ACME DER limit")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return acme.NewError(acme.ErrorMalformedType, "invalid CSR encoding")
	}
	request, err := casapi.ParseSignatureRequest(raw, composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
	})
	if err != nil {
		return acme.NewError(acme.ErrorBadCSRType, "invalid signed CSR")
	}
	projection, err := request.SignatureProjection()
	if err != nil {
		return acme.NewError(acme.ErrorBadCSRType, "invalid CSR projection")
	}
	f.csr, f.signatureRequest = projection, request
	return nil
}
