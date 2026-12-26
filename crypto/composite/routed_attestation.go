// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"
	"encoding/asn1"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// PrepareRoutedAttestedLeaf accepts one permanent identifier, without an
// assigner, as specified by RFC 4043 section 2. The trusted caller must verify
// the identifier against its authenticated order and device authorization.
// The exact SAN must contain only that identity; otherName is never inferred
// from arbitrary template bytes. This function grants no signing authority.
func PrepareRoutedAttestedLeaf(template *x509.Certificate, issuerDER, spki []byte,
	identifier string, limits DERLimits,
) (*RoutedLeaf, error) {
	if template == nil || identifier == "" || !utf8.ValidString(identifier) ||
		limits.check(len(identifier)) != nil ||
		len(template.DNSNames)+len(template.EmailAddresses)+len(template.IPAddresses)+len(template.URIs) != 0 ||
		template.Subject.CommonName != "" && template.Subject.CommonName != identifier {
		return nil, ErrDER
	}
	if _, kem := template.PublicKey.(*mlkem.PublicKey); kem {
		return nil, ErrKey
	}
	return prepareRoutedLeaf(template, issuerDER, spki, limits, identifier)
}

func routedPermanentSAN(identifier string, limits DERLimits) ([]byte, error) {
	if identifier == "" || !utf8.ValidString(identifier) || limits.check(len(identifier)) != nil {
		return nil, ErrDER
	}
	value, err := asn1.Marshal(struct {
		Identifier string `asn1:"utf8"`
	}{Identifier: identifier})
	if err != nil {
		return nil, ErrDER
	}
	other, err := asn1.MarshalWithParams(struct {
		TypeID asn1.ObjectIdentifier
		Value  asn1.RawValue
	}{
		TypeID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 3},
		Value: asn1.RawValue{
			Class:      2,
			Tag:        0,
			IsCompound: true,
			Bytes:      value,
		},
	}, "tag:0")
	if err != nil {
		return nil, ErrDER
	}
	return boundedSequence(limits, other)
}
