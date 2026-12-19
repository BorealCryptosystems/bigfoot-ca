// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

// C2SPPrefixURLOID is the noncritical mtc-tlog v0.2.0 CA extension.
const C2SPPrefixURLOID = "1.3.6.1.4.1.64829.2.2"

// C2SPPrefixURLObjectID returns the mtc-tlog v0.2.0 CA extension identifier.
func C2SPPrefixURLObjectID() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}
}

const maxC2SPCAURLCount = 16
const maxC2SPCAURLBytes = 2048

// EncodeC2SPPrefixURLs builds the mtc-tlog v0.2.0 noncritical CA extension.
// Each URL must already be a canonical HTTPS prefix; duplicate URLs are
// refused. Callers bound the resulting certificate before distributing it.
func EncodeC2SPPrefixURLs(prefixes []string) ([]byte, error) {
	if len(prefixes) == 0 || len(prefixes) > maxC2SPCAURLCount {
		return nil, errors.New("mtc: invalid C2SP prefix count")
	}
	seen := make(map[string]bool, len(prefixes))
	var content []byte
	for _, prefix := range prefixes {
		if len(prefix) > maxC2SPCAURLBytes || !canonicalPublicURL(prefix, true) ||
			seen[prefix] {
			return nil, errors.New("mtc: invalid C2SP prefix URL")
		}
		seen[prefix] = true
		item, err := asn1.MarshalWithParams(prefix, "ia5")
		if err != nil {
			return nil, err
		}
		content = append(content, item...)
	}
	return asn1.Marshal(asn1.RawValue{
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      content,
	})
}

// HasC2SPPrefixURL checks the complete SEQUENCE OF IA5String in a CA
// certificate. A malformed entry, a critical or repeated extension, or a
// noncanonical URL invalidates the whole extension even if another entry
// contains the requested prefix. Callers bound the certificate DER before
// parsing it into the supplied x509.Certificate.
func HasC2SPPrefixURL(issuer *x509.Certificate, prefix string) bool {
	if issuer == nil || !issuer.IsCA || !canonicalPublicURL(prefix, true) {
		return false
	}
	seen := false
	found := false
	for _, extension := range issuer.Extensions {
		if !extension.Id.Equal(C2SPPrefixURLObjectID()) {
			continue
		}
		if seen || extension.Critical {
			return false
		}
		seen = true
		var sequence asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &sequence)
		if err != nil || len(rest) != 0 || sequence.Class != 0 ||
			sequence.Tag != asn1.TagSequence || !sequence.IsCompound ||
			len(sequence.Bytes) == 0 {
			return false
		}
		for content := sequence.Bytes; len(content) != 0; {
			var item asn1.RawValue
			content, err = asn1.Unmarshal(content, &item)
			if err != nil || item.Class != 0 || item.Tag != asn1.TagIA5String ||
				item.IsCompound || len(item.Bytes) == 0 {
				return false
			}
			for _, octet := range item.Bytes {
				if octet > 0x7f {
					return false
				}
			}
			url := string(item.Bytes)
			if !canonicalPublicURL(url, true) {
				return false
			}
			found = found || url == prefix
		}
	}
	return seen && found
}
