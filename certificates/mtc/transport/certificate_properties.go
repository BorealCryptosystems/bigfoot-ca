// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

const (
	// CertificatePropertiesMediaType is the PEM chain format in Trust Anchor
	// IDs -08, section 7.3, used by the ACME extension in section 7.4.
	CertificatePropertiesMediaType        = "application/pem-certificate-chain-with-properties"
	trustAnchorIDProperty          uint16 = 0
	trustAnchorGroupsProperty      uint16 = 1
	maxPropertyListBytes                  = 1<<16 - 1
)

// EncodeCertificateProperties encodes the certification path properties from
// draft-ietf-tls-trust-anchor-ids-08, section 7. The ID is the contents of a
// DER RELATIVE-OID under 1.3.6.1.4.1. Group patterns are the binary patterns
// described in section 5.3.1, without their one-byte length prefixes. An
// empty group list omits that property; it never asserts group membership.
func EncodeCertificateProperties(anchorID []byte, groups [][]byte) ([]byte, error) {
	if _, err := certificate.Name(anchorID); err != nil {
		return nil, errInput
	}
	listLength := 4 + len(anchorID)
	groupLength := 0
	for _, pattern := range groups {
		if len(pattern) == 0 || len(pattern) > 255 || !validGroupPattern(pattern) {
			return nil, errInput
		}
		groupLength += 1 + len(pattern)
		if groupLength > maxPropertyListBytes-2 {
			return nil, errInput
		}
	}
	if len(groups) != 0 {
		listLength += 4 + 2 + groupLength
	}
	if listLength > maxPropertyListBytes {
		return nil, errInput
	}
	encoded := make([]byte, 2+listLength)
	binary.BigEndian.PutUint16(encoded[:2], uint16(listLength))
	binary.BigEndian.PutUint16(encoded[2:4], trustAnchorIDProperty)
	binary.BigEndian.PutUint16(encoded[4:6], uint16(len(anchorID)))
	offset := copy(encoded[6:], anchorID) + 6
	if len(groups) != 0 {
		binary.BigEndian.PutUint16(encoded[offset:offset+2], trustAnchorGroupsProperty)
		binary.BigEndian.PutUint16(encoded[offset+2:offset+4], uint16(2+groupLength))
		binary.BigEndian.PutUint16(encoded[offset+4:offset+6], uint16(groupLength))
		offset += 6
		for _, pattern := range groups {
			encoded[offset] = byte(len(pattern))
			offset++
			offset += copy(encoded[offset:], pattern)
		}
	}
	return encoded, nil
}

// CertificatePropertiesPEM is the first block of the ACME
// application/pem-certificate-chain-with-properties representation.
func CertificatePropertiesPEM(anchorID []byte, groups [][]byte) ([]byte, error) {
	encoded, err := EncodeCertificateProperties(anchorID, groups)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE PROPERTIES", Bytes: encoded,
	}), nil
}

// DecodeCertificateProperties validates the path metadata for a relying
// client. Unknown numerically ordered property types are ignored as required
// by the extensible format. An absent trust anchor ID is returned as nil;
// callers that need one must enforce it against their own trust policy.
// A zero-length group pattern is syntactically valid but matches no ID.
func DecodeCertificateProperties(data []byte) ([]byte, [][]byte, error) {
	if len(data) < 2 || len(data) > maxPropertyListBytes+2 ||
		int(binary.BigEndian.Uint16(data[:2])) != len(data)-2 {
		return nil, nil, errInput
	}
	var anchorID []byte
	var groups [][]byte
	var previous uint16
	first := true
	for offset := 2; offset < len(data); {
		if len(data)-offset < 4 {
			return nil, nil, errInput
		}
		typ := binary.BigEndian.Uint16(data[offset : offset+2])
		length := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4
		if !first && typ <= previous || length > len(data)-offset {
			return nil, nil, errInput
		}
		first, previous = false, typ
		value := data[offset : offset+length]
		offset += length
		switch typ {
		case trustAnchorIDProperty:
			if _, err := certificate.Name(value); err != nil {
				return nil, nil, errInput
			}
			anchorID = bytes.Clone(value)
		case trustAnchorGroupsProperty:
			if len(value) < 3 || int(binary.BigEndian.Uint16(value[:2])) != len(value)-2 {
				return nil, nil, errInput
			}
			for groupOffset := 2; groupOffset < len(value); {
				groupLength := int(value[groupOffset])
				groupOffset++
				if groupLength > len(value)-groupOffset ||
					groupLength != 0 &&
						!validGroupPattern(value[groupOffset:groupOffset+groupLength]) {
					return nil, nil, errInput
				}
				groups = append(groups,
					bytes.Clone(value[groupOffset:groupOffset+groupLength]))
				groupOffset += groupLength
			}
		}
	}
	return anchorID, groups, nil
}

func validGroupPattern(data []byte) bool {
	components := 0
	for offset := 0; offset < len(data); components++ {
		min, next, ok := readPatternArc(data, offset)
		if !ok || next >= len(data) {
			return false
		}
		offset = next
		if data[offset] == 0x80 {
			offset++
			continue
		}
		max, next, ok := readPatternArc(data, offset)
		if !ok || min.Cmp(max) > 0 {
			return false
		}
		offset = next
	}
	return components > 0
}

func readPatternArc(data []byte, offset int) (*big.Int, int, bool) {
	if offset >= len(data) || data[offset] == 0x80 {
		return nil, offset, false
	}
	value := new(big.Int)
	for first := true; ; first = false {
		if offset >= len(data) || first && data[offset] == 0x80 {
			return nil, offset, false
		}
		octet := data[offset]
		offset++
		value.Lsh(value, 7)
		value.Or(value, big.NewInt(int64(octet&0x7f)))
		if octet&0x80 == 0 {
			return value, offset, true
		}
	}
}
