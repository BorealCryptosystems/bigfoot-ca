// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package merkle implements the SHA-256 tree and subtree algorithms of
// RFC 9162 section 2.1 and draft-ietf-plants-merkle-tree-certs-09 section 4.
// It does not authenticate log checkpoints or cosignatures.
package merkle

import (
	"crypto/sha256"
	"errors"
	"math/bits"
)

const MaxTreeSize uint64 = (1 << 48) - 1

var ErrRange = errors.New("mtc merkle: invalid range or index")
var ErrProof = errors.New("mtc merkle: invalid proof")

type Hash [sha256.Size]byte

type Interval struct {
	Start uint64
	End   uint64
}

// Tree retains only leaf hashes. Its callers own the original entry bytes.
// A Tree must not be mutated concurrently with a read or another mutation.
type Tree struct {
	leaves     []Hash
	maxEntries uint64
}

func EmptyHash() Hash { return sha256.Sum256(nil) }

func LeafHash(entry []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(entry)
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

func NodeHash(left, right Hash) Hash {
	var data [1 + 2*sha256.Size]byte
	data[0] = 1
	copy(data[1:1+sha256.Size], left[:])
	copy(data[1+sha256.Size:], right[:])
	return sha256.Sum256(data[:])
}

// NewTree is an in-memory helper. maxEntries is an effective application
// limit supplied by its caller; it must not exceed the protocol maximum.
func NewTree(entries [][]byte, maxEntries uint64) (*Tree, error) {
	if maxEntries > MaxTreeSize || uint64(len(entries)) > maxEntries {
		return nil, ErrRange
	}
	t := &Tree{leaves: make([]Hash, len(entries)), maxEntries: maxEntries}
	for i, entry := range entries {
		t.leaves[i] = LeafHash(entry)
	}
	return t, nil
}

func (t *Tree) Size() uint64 { return uint64(len(t.leaves)) }

func (t *Tree) Append(entry []byte) error {
	if t.Size() == t.maxEntries {
		return ErrRange
	}
	t.leaves = append(t.leaves, LeafHash(entry))
	return nil
}

func largestPowerBelow(n int) int { return 1 << (bits.Len(uint(n-1)) - 1) }

func root(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return EmptyHash()
	case 1:
		return leaves[0]
	default:
		split := largestPowerBelow(len(leaves))
		return NodeHash(root(leaves[:split]), root(leaves[split:]))
	}
}

func (t *Tree) Root() Hash { return root(t.leaves) }

// ValidSubtree implements the BIT_CEIL alignment rule. Empty intervals are
// valid, including [x,x), because BIT_CEIL(0) is one.
func ValidSubtree(start, end uint64) bool {
	if start > end || end > MaxTreeSize {
		return false
	}
	size := end - start
	if size == 0 || start == 0 {
		return true
	}
	alignment := uint64(1) << bits.Len64(size-1)
	return start&(alignment-1) == 0
}

func (t *Tree) SubtreeHash(start, end uint64) (Hash, error) {
	if !ValidSubtree(start, end) || end > t.Size() {
		return Hash{}, ErrRange
	}
	return root(t.leaves[int(start):int(end)]), nil
}

func inclusionPath(leaves []Hash, index int) []Hash {
	if len(leaves) == 1 {
		return nil
	}
	split := largestPowerBelow(len(leaves))
	if index < split {
		return append(inclusionPath(leaves[:split], index), root(leaves[split:]))
	}
	return append(inclusionPath(leaves[split:], index-split), root(leaves[:split]))
}

func (t *Tree) InclusionProof(start, end, index uint64) ([]Hash, error) {
	if !ValidSubtree(start, end) || end > t.Size() || index < start || index >= end {
		return nil, ErrRange
	}
	return inclusionPath(t.leaves[int(start):int(end)], int(index-start)), nil
}

func EvaluateInclusion(start, end, index uint64, leaf Hash, proof []Hash) (Hash, error) {
	if !ValidSubtree(start, end) || index < start || index >= end || len(proof) > 48 {
		return Hash{}, ErrProof
	}
	fn, sn := index-start, end-start-1
	result := leaf
	for _, sibling := range proof {
		if sn == 0 {
			return Hash{}, ErrProof
		}
		if fn&1 != 0 || fn == sn {
			result = NodeHash(sibling, result)
			for fn&1 == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			result = NodeHash(result, sibling)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return Hash{}, ErrProof
	}
	return result, nil
}

func VerifyInclusion(start, end, index uint64, leaf Hash, proof []Hash, subtree Hash) bool {
	got, err := EvaluateInclusion(start, end, index, leaf, proof)
	return err == nil && got == subtree
}

func consistencyPath(leaves []Hash, start, end int, omitRoot bool) []Hash {
	if start == 0 && end == len(leaves) {
		if omitRoot {
			return nil
		}
		return []Hash{root(leaves)}
	}
	split := largestPowerBelow(len(leaves))
	if end <= split {
		return append(consistencyPath(leaves[:split], start, end, omitRoot), root(leaves[split:]))
	}
	if start >= split {
		return append(consistencyPath(leaves[split:], start-split, end-split, omitRoot), root(leaves[:split]))
	}
	return append(consistencyPath(leaves[split:], 0, end-split, false), root(leaves[:split]))
}

func (t *Tree) ConsistencyProof(start, end, size uint64) ([]Hash, error) {
	if !ValidSubtree(start, end) || end > size || size > t.Size() {
		return nil, ErrRange
	}
	if start == end {
		return nil, nil
	}
	return consistencyPath(t.leaves[:int(size)], int(start), int(end), true), nil
}

// VerifyConsistency checks both the subtree and full-tree roots. Empty
// subtrees carry no information about the full-tree root, as specified by
// MTC -09 section 4.4.3; callers must authenticate that root separately.
func VerifyConsistency(size, start, end uint64, proof []Hash, subtree, full Hash) bool {
	if !ValidSubtree(start, end) || end > size || size > MaxTreeSize || len(proof) > 96 {
		return false
	}
	if start == end {
		return len(proof) == 0 && subtree == EmptyHash()
	}
	first, ok := boundSubtree(size, start, end, proof, subtree, full)
	return ok && first == subtree
}

// boundSubtree assumes a nonempty valid interval within size and a bounded
// path. It releases the computed subtree only after reproducing the target.
func boundSubtree(size, start, end uint64, proof []Hash, subtree, full Hash) (Hash, bool) {
	fn, sn, tn := start, end-1, size-1
	if sn == tn {
		for fn != sn {
			fn >>= 1
			sn >>= 1
			tn >>= 1
		}
	} else {
		for fn != sn && sn&1 != 0 {
			fn >>= 1
			sn >>= 1
			tn >>= 1
		}
	}
	var first, second Hash
	if fn == sn {
		first, second = subtree, subtree
	} else {
		if len(proof) == 0 {
			return Hash{}, false
		}
		first, second = proof[0], proof[0]
		proof = proof[1:]
	}
	for _, node := range proof {
		if tn == 0 {
			return Hash{}, false
		}
		if sn&1 != 0 || sn == tn {
			if fn < sn {
				first = NodeHash(node, first)
			}
			second = NodeHash(node, second)
			for sn&1 == 0 {
				fn >>= 1
				sn >>= 1
				tn >>= 1
			}
		} else {
			second = NodeHash(second, node)
		}
		fn >>= 1
		sn >>= 1
		tn >>= 1
	}
	if tn != 0 || second != full {
		return Hash{}, false
	}
	return first, true
}

func Cover(start, end uint64) (Interval, Interval, error) {
	if start > end || end > MaxTreeSize {
		return Interval{}, Interval{}, ErrRange
	}
	if end-start <= 1 {
		return Interval{start, end}, Interval{end, end}, nil
	}
	last := end - 1
	split := bits.Len64(start^last) - 1
	mask := (uint64(1) << split) - 1
	mid := last &^ mask
	leftSplit := bits.Len64(^start & mask)
	leftStart := start &^ ((uint64(1) << leftSplit) - 1)
	return Interval{leftStart, mid}, Interval{mid, end}, nil
}
