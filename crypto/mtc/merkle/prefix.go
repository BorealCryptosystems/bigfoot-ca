// Copyright 2027 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import "math/bits"

// PrefixRoot returns the root at s bound by an RFC 9162 consistency path
// to target at t, for 0 < s < t. At power-of-two s, seed supplies the root
// omitted by the path. Otherwise the path supplies its own starting hash.
// ErrProof means the path did not establish a root, including invalid bounds.
// Only a successful result may be compared with the smaller checkpoint.
// The caller authenticates both checkpoints and checks the log binding.
func PrefixRoot(s, t uint64, proof []Hash, seed, target Hash) (Hash, error) {
	if s == 0 || s >= t || t > MaxTreeSize || len(proof) > 96 {
		return Hash{}, ErrProof
	}
	root, ok := boundSubtree(t, 0, s, proof, seed, target)
	if !ok {
		return Hash{}, ErrProof
	}
	return root, nil
}

// PrefixProof returns the root at s and an owned RFC 9162 path from that
// root to target at t. ErrProof indicates a malformed partition or a wrong
// target. ErrRange means that the validated tree cannot supply this strict,
// nonempty prefix, including a cut hidden inside a perfect node.
// Archive callers must separately enforce the distribution profile.
func (p Partition) PrefixProof(s, t uint64, target Hash) (Hash, []Hash, error) {
	if !p.validShape(t) {
		return Hash{}, nil, ErrProof
	}
	if s == 0 || s >= t {
		if err := p.VerifyTarget(t, target); err != nil {
			return Hash{}, nil, err
		}
		return Hash{}, nil, ErrRange
	}
	w := partitionWalk{p: p, cut: 1, size: s}
	if w.fold(0, t) != target || w.index != len(p.Hashes) {
		return Hash{}, nil, ErrProof
	}
	if !w.found {
		return Hash{}, nil, ErrRange
	}
	root, err := PrefixRoot(s, t, w.path, w.seed, target)
	if err != nil {
		return Hash{}, nil, err
	}
	return root, w.path, nil
}

type partitionWalk struct {
	p     Partition
	cut   int
	index int
	size  uint64
	found bool
	seed  Hash
	path  []Hash
}

// fold visits the canonical tree in leaf order. Each aligned perfect
// partition node is an entire subtree, so recursion stops at its hash.
// A validated shape bounds the depth by 48 and each hash is read once.
func (w *partitionWalk) fold(start, end uint64) Hash {
	next := w.p.Cuts[w.cut]
	if end-start == compactWidth(start, next) {
		h := w.p.Hashes[w.index]
		w.index++
		if end == next {
			w.cut++
		}
		return h
	}
	split := start + 1<<(bits.Len64(end-start-1)-1)
	left := w.fold(start, split)
	right := w.fold(split, end)
	// Only nodes straddling the cut supply siblings. At the first
	// exact split, include the left root unless RFC 9162 omits it.
	if start < w.size && w.size < end {
		if w.size == split {
			w.found = true
			w.seed = left
			if start != 0 {
				w.path = append(w.path, left)
			}
		}
		if w.size <= split {
			w.path = append(w.path, right)
		} else {
			w.path = append(w.path, left)
		}
	}
	return NodeHash(left, right)
}
