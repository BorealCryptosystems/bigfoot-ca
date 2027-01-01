// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"encoding/base64"
	"math"

	"github.com/smallstep/nosql/database"
)

const (
	// generationHeadBytes is the public position, not the protected journal.
	positionBytes   = 8 + 32
	statementBytes  = 32
	journalBytes    = generationHeadBytes + 3 + 2 + 2
	conflictBytes   = 2*positionBytes + 3*32 + 1
	resolutionBytes = positionBytes + 32 + 1 + 2
	scopeBytes      = positionBytes + 1 + 8 + 32
)

func (limits generationRecordLimits) baseBytes() (int, error) {
	if limits.MaxHeads < 1 || limits.MaxHeads > math.MaxUint16 || limits.MaxRanges < 0 {
		return 0, ErrLimit
	}
	base := generationRecordFixedBytes + journalBytes*limits.MaxHeads
	if limits.MaxRanges > (database.MaxBoundedGetValueBytes-base)/generationRangeBytes {
		return 0, ErrLimit
	}
	return base + generationRangeBytes*limits.MaxRanges, nil
}

// maxBytes includes a basic alarm and an attestation per permitted journal
// where the store has room. Continuity policies additionally require that
// entire reserve to fit, checked by viewCapacity.
func (limits generationRecordLimits) maxBytes() (int, error) {
	base, err := limits.baseBytes()
	if err != nil {
		return 0, err
	}
	return min(database.MaxBoundedGetValueBytes, base+limits.MaxHeads*(conflictBytes+statementBytes)), nil
}

// viewCapacity protects each journal's alarm slot and all revocation ranges.
// An oversized first witness can always be replaced by the incomplete flag
// already included in journalBytes, without evicting a previous obligation.
func (limits generationRecordLimits) viewCapacity(heads []generationHead) (int, error) {
	base, err := limits.baseBytes()
	if err != nil || len(heads) > limits.MaxHeads {
		return 0, ErrLimit
	}
	return securityBytes(base+limits.MaxHeads*(conflictBytes+statementBytes), heads, true)
}

// securityBytes also bounds input collections before validation allocates
// any duplicate tracking maps. Each field addition is checked while the
// running total still fits the transport ceiling, including on wasm32.
func securityBytes(size int, heads []generationHead, reserved bool) (int, error) {
	if size > database.MaxBoundedGetValueBytes {
		return 0, ErrLimit
	}
	for _, h := range heads {
		if len(h.Additional) >= math.MaxUint16 || len(h.Resolved) > math.MaxUint16 {
			return 0, ErrLimit
		}
		if !reserved && h.Attestation != ([32]byte{}) {
			size += statementBytes
		}
		if h.PMax != (GenerationHead{}) {
			size += positionBytes
		}
		if h.Conflict.Size != 0 {
			if reserved {
				size -= conflictBytes
			}
			if !addConflictBytes(&size, h.Conflict) {
				return 0, ErrLimit
			}
		}
		for _, pair := range h.Additional {
			if !addConflictBytes(&size, pair) {
				return 0, ErrLimit
			}
		}
		for _, r := range h.Resolved {
			if len(r.Pairs) == 0 || len(r.Pairs) > math.MaxUint16 {
				return 0, ErrState
			}
			size += resolutionBytes
			if r.Scope != (HistoricalScope{}) {
				size += scopeBytes
			}
			for _, pair := range r.Pairs {
				if !addConflictBytes(&size, pair) {
					return 0, ErrLimit
				}
			}
		}
		if size > database.MaxBoundedGetValueBytes {
			return 0, ErrLimit
		}
	}
	return size, nil
}

func addConflictBytes(size *int, c HeadConflict) bool {
	if len(c.Witness) > base64.StdEncoding.EncodedLen(maxGenerationProofHashes*32) {
		return false
	}
	// Padding adds at most two bytes to DecodedLen. Canonical witnesses
	// are a whole number of 32-byte hashes, verified again before encoding.
	nodes := base64.StdEncoding.DecodedLen(len(c.Witness)) / 32
	*size += conflictBytes + nodes*32
	return *size <= database.MaxBoundedGetValueBytes
}
