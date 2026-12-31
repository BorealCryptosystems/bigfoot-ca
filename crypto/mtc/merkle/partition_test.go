// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"slices"
	"testing"
)

// The oracle splits the whole prefix recursively, independent of the
// partition builder and its absolute-coordinate, bottom-up reducer.
type partitionOracle map[Interval]Hash

func (o partitionOracle) mth(x, y uint64) Hash {
	i := Interval{x, y}
	if h, ok := o[i]; ok {
		return h
	}
	var h Hash
	switch y - x {
	case 0:
		h = sha256.Sum256(nil)
	case 1:
		var leaf [9]byte
		binary.BigEndian.PutUint64(leaf[1:], x)
		h = sha256.Sum256(leaf[:])
	default:
		split := x + 1<<(bits.Len64(y-x-1)-1)
		l, r := o.mth(x, split), o.mth(split, y)
		var parent [65]byte
		parent[0] = 1
		copy(parent[1:], l[:])
		copy(parent[33:], r[:])
		h = sha256.Sum256(parent[:])
	}
	if o != nil {
		o[i] = h
	}
	return h
}

// direct is the RFC 9162 §2.1.4 SUBPROOF construction, independent of
// the consistency proof creator in the implementation under test.
func (o partitionOracle) direct(start, h, n uint64, known bool, path []Hash) []Hash {
	if h == n {
		if known {
			return path
		}
		return append(path, o.mth(start, n))
	}
	pivot := start + 1<<(bits.Len64(n-start-1)-1)
	if h <= pivot {
		return append(o.direct(start, h, pivot, known, path), o.mth(pivot, n))
	}
	return append(o.direct(pivot, h, n, false, path), o.mth(start, pivot))
}

func (o partitionOracle) read(a, b uint64) (Hash, error) {
	if b <= a || bits.OnesCount64(b-a) != 1 || a%(b-a) != 0 {
		return Hash{}, ErrRange
	}
	return o.mth(a, b), nil
}

func partitionFor(t *testing.T, cuts []uint64, read func(uint64, uint64) (Hash, error)) Partition {
	t.Helper()
	p, err := BuildPartition(cuts, read)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func flip(h Hash) Hash { h[0] ^= 1; return h }

func TestPartitionPairwiseConsistency(t *testing.T) {
	o := partitionOracle{}
	pairs := 0
	for n := uint64(20); n <= 5000; n += 10 {
		top := o.mth(0, n)
		for h := uint64(10); h < n; h += 10 {
			old := o.mth(0, h)
			var path [24]Hash
			if !VerifyConsistency(n, 0, h, o.direct(0, h, n, true, path[:0]), old, top) {
				t.Fatalf("direct %d to %d", h, n)
			}
			p := partitionFor(t, []uint64{0, h, n}, o.read)
			if err := p.Verify(h, old, n, top); err != nil {
				t.Fatalf("%d to %d: %v", h, n, err)
			}
			bad := p
			bad.Hashes = bad.Hashes[:len(p.Hashes)-1]
			if bad.Verify(h, old, n, top) != ErrProof || p.Verify(h, flip(old), n, top) != ErrProof || p.Verify(h, old, n, flip(top)) != ErrProof {
				t.Fatalf("truncation or root change accepted %d to %d", h, n)
			}
			p.Cuts[1] = n
			if p.Verify(h, old, n, top) != ErrProof {
				t.Fatal("duplicate cut")
			}
			p.Cuts[1] = h
			p.Hashes[0][0] ^= 1
			if p.Verify(h, old, n, top) != ErrProof {
				t.Fatal("altered prefix")
			}
			p.Hashes[0][0] ^= 1
			p.Hashes[0], p.Hashes[1] = p.Hashes[1], p.Hashes[0]
			if p.Verify(h, old, n, top) != ErrProof {
				t.Fatal("reordered nodes")
			}
			pairs++
		}
	}
	if pairs != 124750 {
		t.Fatal(pairs)
	}
	t.Logf("%d pairs checked against independent direct proofs", pairs)
}

func TestPartitionAnnex(t *testing.T) {
	entries := [][]byte{{'A'}, {'B'}, {'C'}, {'D'}, {'E'}}
	tree, err := NewTree(entries, 5)
	if err != nil {
		t.Fatal(err)
	}
	h3, _ := tree.SubtreeHash(0, 3)
	h4, _ := tree.SubtreeHash(0, 4)
	n5 := tree.Root()
	if hex.EncodeToString(h3[:]) != "961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5" || hex.EncodeToString(n5[:]) != "2bdbcd79bf92b8dad52ba685f01bef520f0cda04468a13a6bd27bfbeebff64d7" {
		t.Fatal("five-leaf vector")
	}
	direct := []Hash{LeafHash(entries[2]), LeafHash(entries[3]), NodeHash(LeafHash(entries[0]), LeafHash(entries[1])), LeafHash(entries[4])}
	if !VerifyConsistency(5, 0, 3, direct, h3, n5) || VerifyConsistency(5, 0, 3, direct[3:], h3, n5) {
		t.Fatal("direct proof")
	}
	direct[3][0] ^= 1
	if VerifyConsistency(5, 0, 3, direct, h3, n5) {
		t.Fatal("corruption")
	}
	p := partitionFor(t, []uint64{0, 3, 4, 5}, tree.SubtreeHash)
	if p.Verify(3, h3, 5, n5) != nil || p.Verify(4, h4, 5, n5) != nil || p.Verify(4, flip(h4), 5, n5) != ErrProof {
		t.Fatal("segmented proof or changed intermediate")
	}
	incomplete := partitionFor(t, []uint64{0, 4, 5}, tree.SubtreeHash)
	if incomplete.Verify(3, h3, 5, n5) != ErrRange {
		t.Fatal("missing first segment")
	}
	incomplete.Hashes[0][0] ^= 1
	if incomplete.Verify(3, h3, 5, n5) != ErrProof {
		t.Fatal("corruption masked by missing cut")
	}
	cached, err := p.FrontierAt(3, h3, 5, n5)
	if err != nil || len(cached) != 2 {
		t.Fatal("frontier", err)
	}
	if _, err := ExtendFrontier(3, h3, append(cached, Hash{}), 5, n5, p.Hashes[2:]); err != ErrProof {
		t.Fatal("overlong cached frontier", err)
	}
	extended, err := ExtendFrontier(3, h3, cached, 5, n5, p.Hashes[2:])
	if err != nil || !slices.Equal(extended, []Hash{h4, LeafHash(entries[4])}) {
		t.Fatal("extension", err)
	}
	if _, err := ExtendFrontier(3, h3, cached[:1], 5, n5, p.Hashes[2:]); err != ErrProof {
		t.Fatal("truncated cache")
	}
	for _, suffix := range [][]Hash{nil, p.Hashes[3:], p.Hashes[2:3], p.Hashes[1:], {p.Hashes[3], p.Hashes[2]}} {
		if _, err := ExtendFrontier(3, h3, cached, 5, n5, suffix); err != ErrProof {
			t.Fatal("wrong suffix accepted")
		}
	}
	cached[1][0] ^= 1
	if _, err := ExtendFrontier(3, h3, cached, 5, n5, p.Hashes[2:]); err != ErrProof {
		t.Fatal("wrong cache accepted")
	}
	if _, err := p.FrontierAt(3, h3, 5, n5); err != nil {
		t.Fatal("cache alias")
	}
}

func TestPartitionBounds(t *testing.T) {
	o := partitionOracle{}
	for _, n := range []uint64{0, 1, 7, 8, 255, 256, 511, 512, 513, 1023, 1024} {
		cuts := []uint64{0}
		if n != 0 {
			cuts = append(cuts, n)
		}
		p := partitionFor(t, cuts, o.read)
		size := bits.OnesCount64(n)
		if len(p.Hashes) != size || p.Verify(0, EmptyHash(), n, o.mth(0, n)) != nil || p.Verify(n, o.mth(0, n), n, o.mth(0, n)) != nil {
			t.Fatal("boundary", n)
		}
		if p.Verify(0, Hash{}, n, o.mth(0, n)) != ErrProof || p.Verify(n+1, EmptyHash(), n, o.mth(0, n)) != ErrRange {
			t.Fatal("wrong source")
		}
	}
	// Compute the all-equal-leaf tree at the uint48 limit with 48 nodes.
	var levels [48]Hash
	levels[0] = LeafHash([]byte("synthetic"))
	for i := 1; i < 48; i++ {
		levels[i] = NodeHash(levels[i-1], levels[i-1])
	}
	read := func(a, b uint64) (Hash, error) { return levels[bits.TrailingZeros64(b-a)], nil }
	target := levels[0]
	for _, h := range levels[1:] {
		target = NodeHash(h, target)
	}
	for _, floor := range []uint64{0, MaxTreeSize - 1} {
		cuts, err := ArchiveCuts(MaxTreeSize/512, MaxTreeSize, floor, [64]byte{}, false)
		if err != nil || cuts[len(cuts)-1] != MaxTreeSize {
			t.Fatal("uint48 clip")
		}
		p := partitionFor(t, cuts, read)
		if p.VerifyTarget(MaxTreeSize, target) != nil {
			t.Fatal("large tree")
		}
	}
	tooMany := []uint64{0}
	for i := uint64(0); i < 40; i++ {
		tooMany = append(tooMany, (i+1)<<41-1)
	}
	never := func(uint64, uint64) (Hash, error) { t.Fatal("premature read"); return Hash{}, nil }
	for _, cuts := range [][]uint64{nil, {1}, {0, 1, 1}, {0, 5, 3}, {0, MaxTreeSize + 1}, {0, ^uint64(0)}, make([]uint64, MaxPartitionCuts+1), tooMany} {
		if _, err := BuildPartition(cuts, never); err == nil {
			t.Fatal("illegal range accepted")
		}
		if (Partition{Version: 1, Cuts: cuts}).VerifyTarget(1, Hash{}) != ErrProof {
			t.Fatal("illegal shape accepted")
		}
	}
	if _, err := BuildPartition([]uint64{0, 1}, nil); err != ErrRange {
		t.Fatal("nil reader")
	}
	p, err := BuildPartition([]uint64{0, 3}, func(a, b uint64) (Hash, error) {
		if a != 0 {
			return Hash{}, ErrLimit
		}
		return o.read(a, b)
	})
	if err != ErrLimit || p.Version != 0 || p.Cuts != nil || p.Hashes != nil {
		t.Fatal("partial return")
	}
	cuts := []uint64{0, 4}
	p = partitionFor(t, cuts, o.read)
	cuts[1] = 5
	if p.VerifyTarget(4, o.mth(0, 4)) != nil {
		t.Fatal("caller alias")
	}
	p.Version = 2
	if p.VerifyTarget(4, o.mth(0, 4)) != ErrProof {
		t.Fatal("unknown version")
	}
	p.Version = 1
	p.Hashes = append(p.Hashes, Hash{})
	if p.VerifyTarget(4, o.mth(0, 4)) != ErrProof {
		t.Fatal("trailing node")
	}
}
