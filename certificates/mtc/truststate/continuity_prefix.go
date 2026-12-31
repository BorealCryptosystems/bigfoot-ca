// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// prefixLink checks the complete proof against both exact endpoints. A
// conflict witness is local to one log and never designates an authority.
func prefixLink(x, y GenerationHead, hashes []merkle.Hash) bool {
	if x.Log == 0 || x.Log != y.Log || x.Size > y.Size || y.Size > merkle.MaxTreeSize || len(hashes) > maxGenerationProofHashes {
		return false
	}
	if x.Size == 0 && x.Root != merkle.EmptyHash() {
		return false
	}
	if x.Size == y.Size {
		return len(hashes) == 0 && x.Root == y.Root
	}
	return merkle.VerifyConsistency(y.Size, 0, x.Size, hashes, x.Root, y.Root)
}

// The caller authenticates N and verifies the certificate and its exact
// interval against N. The ordered paths are for H, N, then each remaining
// distinct conflict endpoint in first-observed order. An endpoint equal to
// P needs no path. A shorter endpoint is allowed for H alone.
func verifyCommonPrefix(h generationHead, n, p GenerationHead, end uint64, paths [][]merkle.Hash) error {
	if h.Log == 0 || h.Log != p.Log || n.Log != p.Log || h.Size == 0 || h.Incomplete || h.Conflict.Size == 0 || !h.validConflict() || end == 0 || end > p.Size || p.Size > n.Size {
		return ErrContinuityProof
	}
	checked := make(map[GenerationHead]bool)
	index := 0
	link := func(endpoint GenerationHead, reference bool) bool {
		if !reference && endpoint.Size < p.Size {
			return false
		}
		if checked[endpoint] {
			return true
		}
		checked[endpoint] = true
		if endpoint.Size == p.Size {
			return endpoint.Root == p.Root
		}
		if index == len(paths) {
			return false
		}
		proof := paths[index]
		index++
		if endpoint.Size < p.Size {
			return prefixLink(endpoint, p, proof)
		}
		return prefixLink(p, endpoint, proof)
	}
	if !link(GenerationHead{Log: h.Log, Size: h.Size, Root: h.Root}, true) || !link(n, false) {
		return ErrContinuityProof
	}
	for _, c := range h.pairs() {
		for _, root := range []merkle.Hash{c.First, c.Second} {
			if !link(GenerationHead{Log: h.Log, Size: c.Size, Root: root}, false) {
				return ErrContinuityProof
			}
		}
	}
	if index != len(paths) {
		return ErrContinuityProof
	}
	return nil
}

// A shorter decision cannot relax the longest prefix previously used.
// For P <= H, verifyCommonPrefix establishes P -> H and the persisted
// invariant already establishes H -> Pmax. Above H, require a direct
// comparison with the retained obligation, even when it does not grow.
func (h generationHead) verifyObligation(p GenerationHead, path []merkle.Hash) bool {
	if p.Size <= h.Size || h.PMax.Size == 0 {
		return len(path) == 0
	}
	if p.Size < h.PMax.Size {
		return prefixLink(p, h.PMax, path)
	}
	return prefixLink(h.PMax, p, path)
}

// Independent approval and authentication of R are required separately.
func preservesValidatedPrefixes(h generationHead, r GenerationHead, fromHead, fromPrefix []merkle.Hash) bool {
	if h.Incomplete || !h.validConflict() || h.Conflict.Size == 0 ||
		!prefixLink(GenerationHead{Log: h.Log, Size: h.Size, Root: h.Root}, r, fromHead) {
		return false
	}
	if h.PMax.Size == 0 {
		return len(fromPrefix) == 0
	}
	return prefixLink(h.PMax, r, fromPrefix)
}
