// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"encoding/binary"

	"github.com/smallstep/nosql/database"
)

// decodeGenerationSecurityShape reads an existing record under the format
// ceiling, before applying the policy's own bounds. Lengths are checked before
// allocating either list. This allows inspection across an approved limit
// change without applying the new limit retroactively to the old encoding.
func decodeGenerationSecurityShape(data []byte) (generationSecurity, error) {
	if len(data) < generationRecordFixedBytes || len(data) > database.MaxBoundedGetValueBytes {
		return generationSecurity{}, ErrLimit
	}
	heads := int(binary.BigEndian.Uint16(data[148:150]))
	if heads > (len(data)-generationRecordFixedBytes)/generationHeadBytes {
		return generationSecurity{}, ErrState
	}
	at := 150 + heads*generationHeadBytes
	ranges := uint64(binary.BigEndian.Uint32(data[at : at+4]))
	if uint64(len(data)-at-4) != ranges*generationRangeBytes {
		return generationSecurity{}, ErrState
	}
	return decodeGenerationSecurity(data, generationRecordLimits{MaxHeads: max(1, heads), MaxRanges: int(ranges)})
}
