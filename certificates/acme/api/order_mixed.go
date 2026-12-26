// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/base64"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// Route by verified subject key and actual issuer. A recognized composite
// request cannot fall through to classic finalization on a policy failure.
func (f *FinalizeRequest) validateCompositeRoute(issuer string, active bool, p *provisioner.ACME) (bool, error) {
	if f == nil {
		return false, acme.NewError(acme.ErrorMalformedType, "finalize request is absent")
	}
	f.csr = nil
	f.signatureRequest = casapi.X509Request{}
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	encoded := strings.TrimRight(f.CSR, "=")
	if len(encoded) > base64.RawURLEncoding.EncodedLen(limits.MaxBytes) {
		return false, acme.NewError(acme.ErrorBadCSRType, "CSR exceeds size limit")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return false, acme.NewError(acme.ErrorMalformedType, "invalid CSR encoding")
	}
	var req casapi.X509Request
	if active {
		req, err = casapi.ParseSignatureRequest(raw, limits)
	} else {
		if !casapi.HasCompositeRequestKey(raw) {
			return false, nil
		}
		req, err = casapi.ParseCompositeSubjectRequest(raw, limits)
	}
	if err != nil {
		return true, acme.NewError(acme.ErrorBadCSRType, "invalid signing request")
	}
	view, err := req.SignatureProjection()
	if err != nil {
		return true, acme.NewError(acme.ErrorBadCSRType, "invalid CSR metadata")
	}
	name, err := provisioner.SignatureSubjectName(view.PublicKey)
	if err != nil || !provisioner.AllowsSignatureSubject(p, issuer, name) {
		return true, acme.NewError(acme.ErrorBadCSRType, "signature subject profile is not authorized")
	}
	f.csr = view
	f.signatureRequest = req
	return true, nil
}
