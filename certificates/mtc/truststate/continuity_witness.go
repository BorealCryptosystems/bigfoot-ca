// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"encoding/base64"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// PrefixEvidence supplies an independently checkable prefix candidate.
// A candidate grants neither endpoint authority to speak for a log.
type PrefixEvidence struct {
	Prefix, Target GenerationHead
	Path           []merkle.Hash
}

// HistoricalScope fixes the rejected branch and the independent archive
// verification key as part of the local recovery approval.
type HistoricalScope struct {
	Rejected  GenerationHead
	Relations uint8
	Cutoff    int64
	Key       [32]byte
}

type resolvedConflict struct {
	Resume   GenerationHead
	Decision [32]byte
	Pairs    []HeadConflict
	Scope    HistoricalScope
}

// ArchiveReceipt attests to the exact set of qualifying signed statements.
type ArchiveReceipt struct {
	Observed  int64
	Signature []byte
}

func (c HeadConflict) endpoints(log uint16) [2]GenerationHead {
	return [2]GenerationHead{{Log: log, Size: c.Size, Root: c.First}, {Log: log, Size: max(c.Size, c.SecondSize), Root: c.Second}}
}

func encodeWitness(path []merkle.Hash) string {
	raw := make([]byte, 0, len(path)*32)
	for _, n := range path {
		raw = append(raw, n[:]...)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// PrefixPath returns an owned proof from the derived root to the larger
// endpoint. Equal-size conflicts need no path.
func (c HeadConflict) PrefixPath() ([]merkle.Hash, error) {
	if len(c.Witness) > base64.StdEncoding.EncodedLen(maxGenerationProofHashes*32) {
		return nil, ErrLimit
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(c.Witness)
	if err != nil || len(raw)%32 != 0 || base64.StdEncoding.EncodeToString(raw) != c.Witness {
		return nil, ErrState
	}
	path := make([]merkle.Hash, len(raw)/32)
	for i := range path {
		copy(path[i][:], raw[i*32:])
	}
	return path, nil
}

func (c HeadConflict) valid() bool {
	if c.Size == 0 {
		return c == (HeadConflict{})
	}
	if c.Size > merkle.MaxTreeSize {
		return false
	}
	if c.SecondSize == 0 {
		return c.First != c.Second && c.Derived == (merkle.Hash{}) && c.Witness == ""
	}
	if c.SecondSize <= c.Size || c.SecondSize > merkle.MaxTreeSize || c.First == c.Derived {
		return false
	}
	path, err := c.PrefixPath()
	return err == nil && merkle.VerifyConsistency(c.SecondSize, 0, c.Size, path, c.Derived, c.Second)
}
