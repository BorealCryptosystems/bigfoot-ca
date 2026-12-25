// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"encoding/asn1"
	"strings"
)

// PrepareDirectoryValue returns the RFC 5280 comparison form of one issuer
// attribute, without modifying the supplied value octets. tag is its complete
// DER identifier octet. The supported case-ignore DirectoryString attributes,
// printable-only attributes, domainComponent and legacy emailAddress use the
// same string preparation and domain checks as certificate path validation.
// Unsupported or ambiguous values return ("", false), never a raw fallback.
// This comparison profile limits each value to 4096 octets and each OID to
// ten arcs. It is not a certificate or an issuance policy validator.
func PrepareDirectoryValue(oid asn1.ObjectIdentifier, tag int, value []byte) (string, bool) {
	if len(oid) > 10 || len(value) == 0 || len(value) > 4096 || bytes.IndexByte(value, 0) >= 0 {
		return "", false
	}

	switch oid.String() {
	case "0.9.2342.19200300.100.1.25": // domainComponent, RFC 5280 §7.3
		if tag != asn1.TagIA5String || len(value) > 63 || bytes.IndexByte(value, '.') >= 0 ||
			!pathValidASCIIDomain(string(value), false) {
			return "", false
		}
		return strings.ToLower(string(value)), true
	case "1.2.840.113549.1.9.1": // emailAddress, RFC 5280 §4.1.2.6
		if tag != asn1.TagIA5String || len(value) > 255 || !pathValidMailbox(string(value), false) {
			return "", false
		}
		return strings.ToLower(string(value)), true
	case "2.5.4.6": // countryName
		if tag != asn1.TagPrintableString || len(value) != 2 || !countryLetter(value[0]) || !countryLetter(value[1]) {
			return "", false
		}
	case "2.5.4.5", "2.5.4.46": // serialNumber and dnQualifier
		if tag != asn1.TagPrintableString {
			return "", false
		}
	case "2.5.4.3", "2.5.4.4", "2.5.4.7", "2.5.4.8", "2.5.4.9", "2.5.4.10",
		"2.5.4.11", "2.5.4.12", "2.5.4.13", "2.5.4.15", "2.5.4.17", "2.5.4.18",
		"2.5.4.19", "2.5.4.41", "2.5.4.42", "2.5.4.43", "2.5.4.44", "2.5.4.65",
		"2.5.4.97", "0.9.2342.19200300.100.1.1": // X.520 DirectoryString and LDAP uid
		if tag != asn1.TagPrintableString && tag != asn1.TagUTF8String {
			return "", false
		}
	default:
		return "", false
	}

	if tag == asn1.TagPrintableString {
		for _, b := range value {
			if !printableCharacter(b) {
				return "", false
			}
		}
	}
	prepared, ok := pathPrepareDirectoryString(value)
	// An empty prepared value cannot identify an issuer. StringPrep maps
	// U+034F away. A joiner inserted later by stream-safe normalization
	// indicates an unsupported run of non-starters.
	if !ok || prepared == "  " || strings.ContainsRune(prepared, '\u034f') {
		return "", false
	}
	return prepared, true
}

func countryLetter(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}
