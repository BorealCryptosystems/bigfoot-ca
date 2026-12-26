// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
)

// The renderer stores explicit SANs in ExtraExtensions, whereas parsed
// certificates expose them in Extensions. Compare that effective representation
// before signing; the signed leaf is independently checked at publication.
// The certificate planner rejects substitutions of structured DNS/IP/URI
// fields and requires an exact typed match for a permanent identifier.
func validateRenderedOrderIdentifiers(order *Order, leaf *x509.Certificate, csr *x509.CertificateRequest) error {
	if leaf == nil {
		return errors.New("rendered ACME identity is unavailable")
	}
	projected := *leaf
	projected.Extensions = append([]pkix.Extension(nil), leaf.Extensions...)
	found := false
	for _, ext := range leaf.ExtraExtensions {
		if !ext.Id.Equal(classicSQLSubjectAltNameOID) {
			continue
		}
		if found {
			return errors.New("duplicate rendered ACME SAN")
		}
		found = true
		kept := projected.Extensions[:0]
		for _, existing := range projected.Extensions {
			if !existing.Id.Equal(classicSQLSubjectAltNameOID) {
				kept = append(kept, existing)
			}
		}
		projected.Extensions = append(kept, ext)
	}
	return ValidateIssuedOrderIdentifiers(order, &projected, csr)
}
