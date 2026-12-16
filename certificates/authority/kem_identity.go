// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"net"
	"sort"
	"strings"
)

var (
	kemSANExtension              = asn1.ObjectIdentifier{2, 5, 29, 17}
	kemKeyUsageExtension         = asn1.ObjectIdentifier{2, 5, 29, 15}
	kemBasicConstraintsExtension = asn1.ObjectIdentifier{2, 5, 29, 19}
)

// validateKEMOrderIdentity checks the final template against the names
// authorized by the ACME order. ExtraExtensions must not override fields
// checked here when the certificate is encoded.
func validateKEMOrderIdentity(authorized, final *x509.Certificate) error {
	if authorized == nil || final == nil {
		return errors.New("ML-KEM order identity is missing")
	}
	for _, extension := range final.ExtraExtensions {
		if extension.Id.Equal(kemSANExtension) ||
			extension.Id.Equal(kemKeyUsageExtension) ||
			extension.Id.Equal(kemBasicConstraintsExtension) {
			return errors.New("ML-KEM template overrides a protected extension")
		}
	}
	if len(final.EmailAddresses) != 0 || len(final.URIs) != 0 ||
		!equalKEMDNSNames(authorized.DNSNames, final.DNSNames) ||
		!equalKEMIPs(authorized.IPAddresses, final.IPAddresses) {
		return errors.New("ML-KEM template changes authorized identifiers")
	}
	if final.Subject.CommonName != "" {
		name := final.Subject.CommonName
		matched := false
		for _, candidate := range authorized.DNSNames {
			matched = matched || strings.EqualFold(name, candidate)
		}
		for _, candidate := range authorized.IPAddresses {
			matched = matched || net.ParseIP(name) != nil &&
				net.ParseIP(name).Equal(candidate)
		}
		if !matched {
			return errors.New("ML-KEM template changes the authorized common name")
		}
	}
	return nil
}

func equalKEMDNSNames(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	a := make([]string, len(left))
	b := make([]string, len(right))
	for i := range left {
		a[i] = strings.ToLower(left[i])
		b[i] = strings.ToLower(right[i])
	}
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalKEMIPs(left, right []net.IP) bool {
	if len(left) != len(right) {
		return false
	}
	a := make([]string, len(left))
	b := make([]string, len(right))
	for i := range left {
		a[i] = left[i].String()
		b[i] = right[i].String()
	}
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
