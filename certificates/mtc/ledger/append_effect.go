// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

// AppendEffectKind identifies one exact issuance append in the SQL registry.
const AppendEffectKind byte = 5

type appendEffectInput struct {
	RequestID     [32]byte
	Index         uint64
	EntryDigest   [32]byte
	PayloadDigest [32]byte
}

// AppendEffectClaim derives the claim from the exact entry and payload. The
// caller must still reserve it on the pinned SQL lease before local append.
func AppendEffectClaim(generation uint64, requestID [32]byte,
	index uint64, entry, payload []byte,
) (effect.Claim, error) {
	if generation == 0 || requestID == [32]byte{} ||
		len(entry) == 0 || len(payload) == 0 {
		return effect.Claim{}, effect.ErrInvalid
	}
	input := appendEffectInput{
		RequestID:     requestID,
		Index:         index,
		EntryDigest:   sha256.Sum256(entry),
		PayloadDigest: sha256.Sum256(payload),
	}
	digest, err := effect.PayloadDigest(AppendEffectKind, input)
	if err != nil {
		return effect.Claim{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-append-effect-id/v2\x00"))
	_, _ = h.Write(requestID[:])
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], index)
	_, _ = h.Write(number[:])
	_, _ = h.Write(digest[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return effect.Claim{
		Generation: generation,
		ID:         id,
		Digest:     digest,
		Kind:       AppendEffectKind,
	}, nil
}
