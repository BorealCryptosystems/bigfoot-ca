// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

type nameAuthorizationLookup interface {
	HasValidNameAuthorization(context.Context, string,
		acme.Identifier, bool) (bool, error)
}

// nameRevocationAuthorization implements the RFC 8555 account path for a
// certificate whose identifiers are all DNS names or IP addresses. The
// caller has already matched the DER against the certificate stored by CA.
func nameRevocationAuthorization(ctx context.Context, db acme.DB,
	certificate *x509.Certificate, account *acme.Account,
	denied *acme.Error,
) *acme.Error {
	lookup, ok := db.(nameAuthorizationLookup)
	if !ok || account == nil || !account.IsValid() {
		return denied
	}
	identifiers, ok := certificateDNSIPIdentifiers(certificate)
	if !ok {
		return denied
	}
	for _, identifier := range identifiers {
		wildcard := identifier.Type == acme.DNS &&
			strings.HasPrefix(identifier.Value, "*.")
		valid, err := lookup.HasValidNameAuthorization(ctx, account.ID,
			identifier, wildcard)
		if err != nil {
			return acme.NewErrorISE("error checking ACME name authorization: %v", err)
		}
		if !valid {
			return denied
		}
	}
	return nil
}

func certificateDNSIPIdentifiers(certificate *x509.Certificate) (
	[]acme.Identifier, bool,
) {
	if certificate == nil ||
		len(certificate.EmailAddresses) != 0 || len(certificate.URIs) != 0 ||
		!onlyDNSAndIPSAN(certificate) {
		return nil, false
	}
	count := len(certificate.DNSNames) + len(certificate.IPAddresses)
	if count == 0 || count > acme.MaxOrderIdentifiers {
		return nil, false
	}
	identifiers := make([]acme.Identifier, 0, count)
	commonNameMatched := certificate.Subject.CommonName == ""
	for _, name := range certificate.DNSNames {
		identifiers = append(identifiers, acme.Identifier{
			Type: acme.DNS, Value: name,
		})
		if strings.EqualFold(certificate.Subject.CommonName, name) {
			commonNameMatched = true
		}
	}
	for _, address := range certificate.IPAddresses {
		if address == nil {
			return nil, false
		}
		value := address.String()
		identifiers = append(identifiers, acme.Identifier{
			Type: acme.IP, Value: value,
		})
		if certificate.Subject.CommonName == value {
			commonNameMatched = true
		}
	}
	return identifiers, commonNameMatched
}

var subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}

// onlyDNSAndIPSAN refuses other GeneralName forms, including types that
// crypto/x509 does not expose as parsed certificate fields.
func onlyDNSAndIPSAN(certificate *x509.Certificate) bool {
	seen := false
	count := 0
	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(subjectAltNameOID) {
			continue
		}
		if seen {
			return false
		}
		seen = true
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &names)
		if err != nil || len(rest) != 0 {
			return false
		}
		for _, name := range names {
			if name.Class != asn1.ClassContextSpecific || name.IsCompound ||
				(name.Tag != 2 && name.Tag != 7) {
				return false
			}
			count++
		}
	}
	return seen && count == len(certificate.DNSNames)+len(certificate.IPAddresses)
}
