// Copyright 2026 BorealCryptosystems. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const extensionTrustAnchors uint16 = 51764

// trustAnchorList encodes the extension_data of trust_anchors. The wire
// format and the 32-byte ID bound come from draft-ietf-tls-trust-anchor-ids-08.
func trustAnchorList(ids [][]byte, allowEmpty bool) ([]byte, error) {
	if !allowEmpty && len(ids) == 0 {
		return nil, errors.New("tls: available trust anchor list is empty")
	}
	length := 0
	for _, id := range ids {
		if err := validateTrustAnchorID(id); err != nil {
			return nil, err
		}
		length += 1 + len(id)
		if length > 65535 {
			return nil, errors.New("tls: trust anchor list exceeds 65535 bytes")
		}
	}
	result := make([]byte, 2+length)
	binary.BigEndian.PutUint16(result, uint16(length))
	offset := 2
	for _, id := range ids {
		result[offset] = byte(len(id))
		offset++
		offset += copy(result[offset:], id)
	}
	return result, nil
}

func parseTrustAnchorList(data []byte, allowEmpty bool) ([][]byte, error) {
	if len(data) < 2 {
		return nil, errors.New("tls: short trust anchor list")
	}
	length := int(binary.BigEndian.Uint16(data))
	if length != len(data)-2 {
		return nil, errors.New("tls: inconsistent trust anchor list length")
	}
	if !allowEmpty && length == 0 {
		return nil, errors.New("tls: available trust anchor list is empty")
	}
	ids := make([][]byte, 0)
	for offset := 2; offset < len(data); {
		idLength := int(data[offset])
		offset++
		if idLength == 0 || idLength > 32 || idLength > len(data)-offset {
			return nil, errors.New("tls: malformed trust anchor ID length")
		}
		id := data[offset : offset+idLength]
		if err := validateTrustAnchorID(id); err != nil {
			return nil, err
		}
		ids = append(ids, append([]byte(nil), id...))
		offset += idLength
	}
	return ids, nil
}

func validateTrustAnchorID(id []byte) error {
	if len(id) == 0 || len(id) > 32 {
		return fmt.Errorf("tls: trust anchor ID length %d is outside 1..32", len(id))
	}
	// TrustAnchorID contains the content octets of a RELATIVE-OID. Each
	// subidentifier uses a shortest-form base-128 encoding.
	start := 0
	for i, b := range id {
		if i == start && b == 0x80 {
			return errors.New("tls: non-minimal trust anchor ID")
		}
		if b&0x80 == 0 {
			start = i + 1
		}
	}
	if start != len(id) {
		return errors.New("tls: unterminated trust anchor ID")
	}
	return nil
}

func cloneTrustAnchorIDs(ids [][]byte) [][]byte {
	if ids == nil {
		return nil
	}
	clone := make([][]byte, len(ids))
	for i, id := range ids {
		clone[i] = append([]byte(nil), id...)
	}
	return clone
}

func containsTrustAnchorID(ids [][]byte, id []byte) bool {
	for _, candidate := range ids {
		if bytes.Equal(candidate, id) {
			return true
		}
	}
	return false
}

// trustAnchorMatches checks the individual ID and the configured group
// patterns for one certification path. Invalid patterns fail closed.
func trustAnchorMatches(requested [][]byte, cert *Certificate) bool {
	if cert == nil || validateTrustAnchorID(cert.TrustAnchorID) != nil {
		return false
	}
	for _, id := range requested {
		if bytes.Equal(id, cert.TrustAnchorID) {
			return true
		}
		for _, pattern := range cert.TrustAnchorGroupPatterns {
			if groupPatternMatches(pattern, id) {
				return true
			}
		}
	}
	return false
}

func groupPatternMatches(pattern, id []byte) bool {
	if len(pattern) == 0 || len(pattern) > 255 ||
		validateTrustAnchorID(id) != nil {
		return false
	}
	patternOffset, idOffset := 0, 0
	for patternOffset < len(pattern) && idOffset < len(id) {
		minimum, next, ok := readPatternArc(pattern, patternOffset)
		if !ok || next >= len(pattern) {
			return false
		}
		patternOffset = next
		infinite := pattern[patternOffset] == 0x80
		var maximum []byte
		if infinite {
			patternOffset++
		} else {
			maximum, next, ok = readPatternArc(pattern, patternOffset)
			if !ok || compareArcs(minimum, maximum) > 0 {
				return false
			}
			patternOffset = next
		}
		arc, next, ok := readPatternArc(id, idOffset)
		if !ok || compareArcs(arc, minimum) < 0 ||
			!infinite && compareArcs(arc, maximum) > 0 {
			return false
		}
		idOffset = next
	}
	return patternOffset == len(pattern) && idOffset == len(id)
}

func readPatternArc(data []byte, offset int) ([]byte, int, bool) {
	if offset >= len(data) || data[offset] == 0x80 {
		return nil, offset, false
	}
	for index := offset; index < len(data); index++ {
		if data[index]&0x80 == 0 {
			return data[offset : index+1], index + 1, true
		}
	}
	return nil, offset, false
}

func compareArcs(left, right []byte) int {
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return bytes.Compare(left, right)
}

func availableTrustAnchorIDs(config *Config, hello *ClientHelloInfo, selected *Certificate) ([][]byte, error) {
	var available [][]byte
	for i := range config.Certificates {
		cert := &config.Certificates[i]
		if len(cert.TrustAnchorID) == 0 {
			continue
		}
		if err := validateTrustAnchorID(cert.TrustAnchorID); err != nil {
			return nil, err
		}
		if err := hello.SupportsCertificate(cert); err == nil &&
			!containsTrustAnchorID(available, cert.TrustAnchorID) {
			available = append(available, append([]byte(nil), cert.TrustAnchorID...))
		}
	}
	if selected != nil && len(selected.TrustAnchorID) > 0 {
		if err := validateTrustAnchorID(selected.TrustAnchorID); err != nil {
			return nil, err
		}
		if !containsTrustAnchorID(available, selected.TrustAnchorID) {
			available = append(available, append([]byte(nil), selected.TrustAnchorID...))
		}
	}
	return available, nil
}
