// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/urfave/cli"
)

// RFC 5280 id-ce (2.5.29) extension numbers.
const (
	compositeSAN      = 17
	compositeKeyUsage = 15
	compositeEKU      = 37
)

// Compare the original GeneralNames encoding, including names that the
// projected DNS, email, IP and URI fields of crypto/x509 do not represent.
func sameCompositeSubject(rawSubject []byte, extensions []pkix.Extension, issued *x509.Certificate) bool {
	return issued != nil && len(rawSubject) > 0 && bytes.Equal(rawSubject, issued.RawSubject) &&
		sameCompositeExtension(extensions, issued.Extensions, compositeSAN)
}

func sameCompositeExtension(expected, actual []pkix.Extension, number int) bool {
	left, ok := compositeExtension(expected, number)
	if !ok {
		return false
	}
	right, ok := compositeExtension(actual, number)
	return ok && bytes.Equal(left, right)
}

func compositeExtension(extensions []pkix.Extension, number int) ([]byte, bool) {
	var result []byte
	for _, ext := range extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, number}) {
			if result != nil || len(ext.Value) == 0 {
				return nil, false
			}
			result = ext.Value
		}
	}
	return result, true
}

// Explicit signed usage extensions are immutable. Without an EKU extension
// allow the standard TLS pair or the precise non-TLS purposes requested.
func sameRequestedUsages(request *x509.CertificateRequest, issued *x509.Certificate) bool {
	for _, number := range []int{compositeKeyUsage, compositeEKU} {
		expected, ok := compositeExtension(request.Extensions, number)
		if !ok || expected != nil && !sameCompositeExtension(request.Extensions, issued.Extensions, number) {
			return false
		}
	}
	return true
}

func validateRequestedIdentity(ctx *cli.Context, request *x509.CertificateRequest, issued *x509.Certificate) error {
	expected, err := utils.ExpectedEKUs(ctx)
	if err != nil {
		return err
	}
	if request == nil || !sameCompositeSubject(request.RawSubject, request.Extensions, issued) {
		return errors.New("composite certificate subject or SAN differs from signed request")
	}
	if issued.IsCA || issued.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(issued.ExtKeyUsage) == 0 || len(issued.UnknownExtKeyUsage) != 0 {
		return errors.New("composite certificate has unexpected signing usages")
	}
	if !sameRequestedUsages(request, issued) {
		return errors.New("certificate usage differs from signed request")
	}
	if ext, _ := compositeExtension(request.Extensions, compositeEKU); ext == nil {
		for _, purpose := range issued.ExtKeyUsage {
			if purpose != x509.ExtKeyUsageServerAuth && purpose != x509.ExtKeyUsageClientAuth && !slices.Contains(expected, purpose) {
				return errors.New("certificate has an unrequested purpose")
			}
		}
	}
	return nil
}
