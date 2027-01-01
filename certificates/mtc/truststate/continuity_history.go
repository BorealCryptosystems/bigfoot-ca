// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"slices"
)

func (h generationHead) pairs() []HeadConflict {
	if h.Conflict.Size == 0 {
		return nil
	}
	return append([]HeadConflict{h.Conflict}, h.Additional...)
}

func (h generationHead) frozen() bool { return h.Incomplete || h.Conflict.Size != 0 }

func validPairs(pairs []HeadConflict) bool {
	seen := make(map[conflictIdentity]bool)
	type view struct {
		size     uint64
		root, id [32]byte
	}
	direct := make(map[view]bool)
	for _, c := range pairs {
		key := c.identity()
		if c.Size == 0 || !c.valid() || seen[key] {
			return false
		}
		if c.SecondSize == 0 {
			a, b := view{c.Size, c.First, c.FirstID}, view{c.Size, c.Second, c.SecondID}
			if direct[a] && direct[b] {
				return false
			}
			direct[a], direct[b] = true, true
		}
		seen[key] = true
	}
	return true
}

type conflictIdentity struct {
	Small, Large                     uint64
	First, Second, FirstID, SecondID [32]byte
}

func (c HeadConflict) identity() conflictIdentity {
	k := conflictIdentity{c.Size, c.SecondSize, c.First, c.Second, c.FirstID, c.SecondID}
	if c.SecondSize == 0 && slices.Compare(c.First[:], c.Second[:]) > 0 {
		k.First, k.Second = k.Second, k.First
		k.FirstID, k.SecondID = k.SecondID, k.FirstID
	}
	return k
}

func (h generationHead) validConflict() bool {
	if h.Size == 0 && h.Attestation != ([32]byte{}) {
		return false
	}
	decisions := make(map[[32]byte]bool)
	var last GenerationHead
	for _, r := range h.Resolved {
		if decisions[r.Decision] || r.Resume.Log != h.Log || r.Resume.Size == 0 || r.Resume.Size > h.Size || r.Resume.Size == h.Size && r.Resume.Root != h.Root ||
			r.Resume.Size < last.Size || r.Resume.Size == last.Size && r.Resume.Root != last.Root || r.Decision == ([32]byte{}) ||
			len(r.Pairs) == 0 || !validPairs(r.Pairs) || !r.Scope.valid(r.Resume, r.Pairs) {
			return false
		}
		decisions[r.Decision] = true
		last = r.Resume
	}
	if h.Conflict.Size == 0 {
		return h.Conflict == (HeadConflict{}) && len(h.Additional) == 0 && h.PMax == (GenerationHead{})
	}
	if h.PMax != (GenerationHead{}) && (h.Size == 0 || h.PMax.Log != h.Log || h.PMax.Size <= h.Size || h.PMax.Size >= h.Conflict.Size) {
		return false
	}
	return validPairs(h.pairs())
}

func sameResolutions(a, b []resolvedConflict) bool {
	return slices.EqualFunc(a, b, func(x, y resolvedConflict) bool {
		return x.Resume == y.Resume && x.Decision == y.Decision && x.Scope == y.Scope && slices.Equal(x.Pairs, y.Pairs)
	})
}

func (h generationHead) same(other generationHead) bool {
	return h.Log == other.Log && h.Size == other.Size && h.Root == other.Root && h.Attestation == other.Attestation &&
		h.Conflict == other.Conflict && h.PMax == other.PMax && h.Incomplete == other.Incomplete &&
		slices.Equal(h.Additional, other.Additional) && sameResolutions(h.Resolved, other.Resolved)
}

func (h generationHead) preservedBy(next generationHead, _ bool) bool {
	if next.Log != h.Log || next.Size < h.Size || next.Size == h.Size && (next.Root != h.Root || next.Attestation != h.Attestation) || !sameResolutions(h.Resolved, next.Resolved) {
		return false
	}
	if !h.frozen() {
		return true
	}
	return h.Size == next.Size && h.Conflict == next.Conflict &&
		(h.PMax == next.PMax || next.PMax.Size > h.PMax.Size) && (!h.Incomplete || next.Incomplete) &&
		len(next.Additional) >= len(h.Additional) && slices.Equal(h.Additional, next.Additional[:len(h.Additional)])
}

func (h *generationHead) observe(c HeadConflict) bool {
	if h.Incomplete {
		return false
	}
	if h.Conflict.Size == 0 {
		h.Conflict = c
		return true
	}
	// Equal-size disagreement follows directly from the observed roots.
	// Store each new signed view once. Unequal cuts require their own witness.
	var first, second bool
	for _, v := range h.pairs() {
		if c.SecondSize == 0 && v.SecondSize == 0 && v.Size == c.Size {
			first = first || v.First == c.First && v.FirstID == c.FirstID || v.Second == c.First && v.SecondID == c.FirstID
			second = second || v.First == c.Second && v.FirstID == c.SecondID || v.Second == c.Second && v.SecondID == c.SecondID
		}
		if first && second || v.identity() == c.identity() {
			return false
		}
	}
	h.Additional = append(slices.Clone(h.Additional), c)
	return true
}

func (h generationHead) containsPosition(p GenerationHead) bool {
	for _, c := range h.pairs() {
		ab := c.endpoints(h.Log)
		if p == ab[0] || p == ab[1] {
			return true
		}
	}
	return false
}

func (h generationHead) resolvedHead(r CheckpointResolution, digest [32]byte, id [32]byte) generationHead {
	decision := resolvedConflict{Resume: r.Resume, Decision: digest, Pairs: h.pairs(), Scope: r.Scope}
	return generationHead{Log: h.Log, Size: r.Resume.Size, Root: r.Resume.Root, Attestation: id, Resolved: append(slices.Clone(h.Resolved), decision)}
}
