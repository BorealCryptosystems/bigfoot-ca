// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/base64"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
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
	if !capability.IsSLH(issuerProfile) {
		if f != nil {
			f.csr = nil
			f.slhRequest = casapi.X509Request{}
		}
		return acme.NewError(acme.ErrorBadCSRType, "invalid SLH issuer")
	}
	_, err := f.validateNativeOrSLH(issuerProfile, &provisioner.ACME{})
	return err
}

// The SLH durable store is used when either signature in the pair requires
// RFC 9909. Without an explicit policy, preserve the previous ACME scope.
func (f *FinalizeRequest) validateNativeOrSLH(issuer string, configured *provisioner.ACME) (bool, error) {
	if f == nil {
		return false, acme.NewError(acme.ErrorMalformedType, "finalize request is absent")
	}
	f.csr = nil
	f.slhRequest = casapi.X509Request{}
	if configured == nil {
		return false, acme.NewError(acme.ErrorUnauthorizedType, "missing ACME provisioner")
	}
	encoded := strings.TrimRight(f.CSR, "=")
	if len(encoded) > base64.RawURLEncoding.EncodedLen(maxACMESLHCSRBytes) {
		return false, acme.NewError(acme.ErrorBadCSRType, "CSR exceeds the ACME DER limit")
	}
	der, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return false, acme.WrapError(acme.ErrorMalformedType, err, "error base64url decoding csr")
	}
	useSLH := capability.IsSLH(issuer) || casapi.HasSLHRequestKey(der)
	if !useSLH {
		if err := f.Validate(); err != nil {
			f.csr = nil
			return false, err
		}
		subject, err := provisioner.SignatureSubjectName(f.csr.PublicKey)
		if err != nil || !provisioner.AllowsSignatureSubject(configured, issuer, subject) {
			f.csr = nil
			return false, acme.NewError(acme.ErrorBadCSRType, "signature subject profile is not authorized")
		}
		return false, nil
	}
	request, err := casapi.ParseNativeOrSLHRequest(der, acmeSLHCSRLimits)
	if err != nil {
		return false, acme.WrapError(acme.ErrorBadCSRType, err, "invalid signed csr")
	}
	projection, err := request.SignatureProjection()
	if err != nil {
		return false, acme.WrapError(acme.ErrorBadCSRType, err, "invalid csr metadata")
	}
	subject, err := provisioner.SignatureSubjectName(projection.PublicKey)
	if err != nil || configured.SignaturePolicy == nil && issuer != subject ||
		!provisioner.AllowsSignatureSubject(configured, issuer, subject) {
		return false, acme.NewError(acme.ErrorBadCSRType, "signature subject profile is not authorized")
	}
	f.csr = projection
	f.slhRequest = request
	return true, nil
}
