// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"encoding/binary"
	"math"
)

// tuple frames a versioned domain and bounded, already validated fields.
// Both key and name parsers cap their inputs far below the uint32 limit.
func tuple(domain string, fields ...[]byte) []byte {
	if !validFieldSize(uint64(len(domain))) {
		return nil
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(domain)))
	out = append(out, domain...)
	for _, field := range fields {
		if !validFieldSize(uint64(len(field))) {
			return nil
		}
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}
	return out
}

func validFieldSize(size uint64) bool {
	return size <= math.MaxUint32
}
