// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// ValidateIssuedOrderIdentifiers checks the actually signed leaf against the
// immutable ACME order and authorized CSR. It rejects SAN forms that cannot
// be accounted for by the order, including unknown GeneralName entries.
// Inputs are borrowed and left unchanged. Any mismatch returns an error
// without the identifier values. Signing may already have happened when this
// is called; failure must retain the durable claim for reconciliation and
// never trigger another signature.
func ValidateIssuedOrderIdentifiers(order *Order,
	leaf *x509.Certificate, csr *x509.CertificateRequest,
) error {
	if order == nil || leaf == nil || csr == nil {
		return errors.New("issued ACME identifiers are unavailable")
	}
	permanentIdentifier := ""
	for _, identifier := range order.Identifiers {
		if identifier.Type == PermanentIdentifier {
			if permanentIdentifier != "" || len(order.Identifiers) != 1 {
				return errors.New("invalid ACME permanent identifier order")
			}
			permanentIdentifier = identifier.Value
		}
	}
	otherNames, err := validateClassicSQLGeneralNames(leaf,
		permanentIdentifier != "")
	if err != nil {
		return err
	}
	parsedSANs, err := x509util.ParseSubjectAlternativeNames(leaf)
	if err != nil || len(parsedSANs.EmailAddresses) != 0 ||
		len(parsedSANs.HardwareModuleNames) != 0 ||
		parsedSANs.TPMHardwareDetails != (x509util.TPMHardwareDetails{}) ||
		otherNames != len(parsedSANs.PermanentIdentifiers) {
		return errors.New("issued ACME leaf has unauthorized SAN")
	}
	if permanentIdentifier != "" {
		if otherNames != 1 ||
			parsedSANs.PermanentIdentifiers[0].Identifier !=
				permanentIdentifier ||
			len(parsedSANs.PermanentIdentifiers[0].Assigner) != 0 ||
			len(parsedSANs.DNSNames) != 0 ||
			len(parsedSANs.IPAddresses) != 0 ||
			len(parsedSANs.URIs) != 0 ||
			leaf.Subject.CommonName != csr.Subject.CommonName ||
			leaf.Subject.CommonName != "" &&
				leaf.Subject.CommonName != permanentIdentifier {
			return errors.New("issued ACME permanent identifier differs")
		}
		return nil
	}
	if otherNames != 0 {
		return errors.New("unrequested ACME otherName")
	}
	// canonicalize mutates its argument. Keep the signed request projection
	// unchanged for later comparisons and callers of this validator.
	canonicalCSR := *csr
	canonicalCSR.DNSNames = append([]string(nil), csr.DNSNames...)
	canonicalCSR.IPAddresses = append([]net.IP(nil), csr.IPAddresses...)
	requested, err := order.sans(canonicalize(&canonicalCSR))
	if err != nil {
		return errors.New("ACME CSR identifiers differ from order")
	}
	var expectedDNS, expectedIP, expectedURI []string
	for _, name := range requested {
		switch name.Type {
		case x509util.DNSType:
			expectedDNS = append(expectedDNS, strings.ToLower(name.Value))
		case x509util.IPType:
			ip := net.ParseIP(name.Value)
			if ip == nil {
				return errors.New("invalid ACME order IP")
			}
			expectedIP = append(expectedIP, ip.String())
		case x509util.URIType:
			expectedURI = append(expectedURI, name.Value)
		default:
			return errors.New("unsupported ACME order SAN")
		}
	}
	actualDNS := make([]string, len(parsedSANs.DNSNames))
	for index, name := range parsedSANs.DNSNames {
		actualDNS[index] = strings.ToLower(name)
	}
	actualIP := make([]string, len(parsedSANs.IPAddresses))
	for index, ip := range parsedSANs.IPAddresses {
		actualIP[index] = ip.String()
	}
	actualURI := make([]string, len(parsedSANs.URIs))
	for index, uri := range parsedSANs.URIs {
		actualURI[index] = uri.String()
	}
	for _, values := range [][]string{
		expectedDNS, expectedIP, expectedURI,
		actualDNS, actualIP, actualURI,
	} {
		slices.Sort(values)
	}
	if !slices.Equal(expectedDNS, actualDNS) ||
		!slices.Equal(expectedIP, actualIP) ||
		!slices.Equal(expectedURI, actualURI) {
		return errors.New("issued ACME leaf SANs differ from order")
	}
	if order.containsWireIdentifiers() {
		expectedName := ""
		for _, identifier := range order.Identifiers {
			if identifier.Type == WireUser {
				user, parseErr := wire.ParseUserID(identifier.Value)
				if parseErr != nil || expectedName != "" {
					return errors.New("invalid ACME Wire user")
				}
				expectedName = user.Name
			}
		}
		if expectedName == "" || leaf.Subject.CommonName != expectedName {
			return errors.New("issued ACME Wire subject differs from order")
		}
	} else if leaf.Subject.CommonName != "" &&
		!slices.Contains(expectedDNS,
			strings.ToLower(leaf.Subject.CommonName)) &&
		!slices.Contains(expectedIP, leaf.Subject.CommonName) {
		return errors.New("issued ACME leaf common name differs from order")
	}
	return nil
}
