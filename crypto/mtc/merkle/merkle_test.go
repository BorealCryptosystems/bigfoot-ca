// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"hash"
	"testing"
)

func sampleTree(t *testing.T, count int) *Tree {
	t.Helper()
	entries := make([][]byte, count)
	for i := range entries {
		entries[i] = []byte{byte(i)}
	}
	tree, err := NewTree(entries, uint64(count)+1)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestInclusionAndConsistency(t *testing.T) {
	tree := sampleTree(t, 21)
	for n := uint64(1); n <= tree.Size(); n++ {
		full := root(tree.leaves[:n])
		for end := uint64(0); end <= n; end++ {
			for start := uint64(0); start <= end; start++ {
				if !ValidSubtree(start, end) {
					continue
				}
				subtree, err := tree.SubtreeHash(start, end)
				if err != nil {
					t.Fatal(err)
				}
				proof, err := tree.ConsistencyProof(start, end, n)
				if err != nil || !VerifyConsistency(n, start, end, proof, subtree, full) {
					t.Fatalf("consistency %d [%d,%d): %v", n, start, end, err)
				}
				altered := subtree
				altered[0] ^= 1
				if VerifyConsistency(n, start, end, proof, altered, full) {
					t.Fatal("altered subtree accepted")
				}
				if start == end {
					continue
				}
				badFull := full
				badFull[0] ^= 1
				if VerifyConsistency(n, start, end, proof, subtree, badFull) {
					t.Fatal("altered root accepted")
				}
				if VerifyConsistency(n, start, end, append(append([]Hash(nil), proof...), Hash{}), subtree, full) {
					t.Fatal("extra consistency node accepted")
				}
				if len(proof) > 1 {
					badOrder := append([]Hash(nil), proof...)
					badOrder[0], badOrder[1] = badOrder[1], badOrder[0]
					if VerifyConsistency(n, start, end, badOrder, subtree, full) {
						t.Fatal("reordered consistency nodes accepted")
					}
				}
				for index := start; index < end; index++ {
					path, err := tree.InclusionProof(start, end, index)
					if err != nil || !VerifyInclusion(start, end, index, tree.leaves[index], path, subtree) {
						t.Fatalf("inclusion %d [%d,%d): %v", index, start, end, err)
					}
					if VerifyInclusion(start, end, index, tree.leaves[index], append(append([]Hash(nil), path...), Hash{}), subtree) {
						t.Fatal("extra inclusion node accepted")
					}
					if len(path) > 1 {
						badOrder := append([]Hash(nil), path...)
						badOrder[0], badOrder[1] = badOrder[1], badOrder[0]
						if VerifyInclusion(start, end, index, tree.leaves[index], badOrder, subtree) {
							t.Fatal("reordered inclusion nodes accepted")
						}
					}
					badLeaf := tree.leaves[index]
					badLeaf[0] ^= 1
					if VerifyInclusion(start, end, index, badLeaf, path, subtree) {
						t.Fatal("substituted leaf accepted")
					}
				}
			}
		}
	}
}

func TestRangesAndAppend(t *testing.T) {
	for _, interval := range []Interval{{0, 1 << 47}, {0, MaxTreeSize}, {MaxTreeSize, MaxTreeSize}} {
		if !ValidSubtree(interval.Start, interval.End) {
			t.Fatalf("valid interval rejected: %+v", interval)
		}
	}
	for _, interval := range []Interval{{1 << 46, (1 << 47) + 1}, {1 << 46, MaxTreeSize}, {2, 1}, {0, 1 << 48}} {
		if ValidSubtree(interval.Start, interval.End) {
			t.Fatalf("invalid interval accepted: %+v", interval)
		}
	}
	tree := sampleTree(t, 1)
	if err := tree.Append([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if tree.Root() != NodeHash(LeafHash([]byte{0}), LeafHash([]byte{1})) {
		t.Fatal("append changed leaf order")
	}
	if err := tree.Append([]byte{2}); err == nil {
		t.Fatal("caller entry limit ignored")
	}
	if _, err := NewTree([][]byte{{0}, {1}}, 1); err == nil {
		t.Fatal("oversized initial tree accepted")
	}
	if _, err := NewTree(nil, MaxTreeSize+1); err == nil {
		t.Fatal("invalid caller maximum accepted")
	}
	if _, err := tree.InclusionProof(0, 2, 2); err == nil {
		t.Fatal("out-of-range index accepted")
	}
	if _, err := tree.SubtreeHash(1, 3); err == nil {
		t.Fatal("out-of-range subtree accepted")
	}
	left, right, err := Cover(0, 1<<47)
	if err != nil || left != (Interval{0, 1 << 46}) || right != (Interval{1 << 46, 1 << 47}) {
		t.Fatalf("large-index cover: %v %v %v", left, right, err)
	}
	for _, interval := range []Interval{{2, 1}, {0, MaxTreeSize + 1}} {
		if _, _, err := Cover(interval.Start, interval.End); err == nil {
			t.Fatal("invalid cover interval accepted")
		}
	}
	if _, err := EvaluateInclusion(0, 1, 0, tree.leaves[0], make([]Hash, 49)); err == nil {
		t.Fatal("oversized inclusion proof accepted")
	}
	if VerifyConsistency(1, 0, 1, make([]Hash, 97), tree.leaves[0], tree.leaves[0]) {
		t.Fatal("oversized consistency proof accepted")
	}
	if VerifyConsistency(MaxTreeSize+1, 0, 1, nil, tree.leaves[0], tree.leaves[0]) {
		t.Fatal("oversized tree accepted")
	}
}

func TestEmptySubtreeDoesNotAuthenticateFullRoot(t *testing.T) {
	empty := EmptyHash()
	if !VerifyConsistency(7, 3, 3, nil, empty, Hash{1}) {
		t.Fatal("draft says empty subtree proof does not bind full root")
	}
	if VerifyConsistency(7, 3, 3, []Hash{{1}}, empty, Hash{}) {
		t.Fatal("nonempty proof for empty subtree accepted")
	}
}

func TestDomainSeparation(t *testing.T) {
	if EmptyHash() != sha256.Sum256(nil) {
		t.Fatal("empty hash")
	}
	leaf := LeafHash([]byte("entry"))
	if leaf == sha256.Sum256([]byte("entry")) || leaf == NodeHash(leaf, leaf) {
		t.Fatal("domain separation missing")
	}
	other := LeafHash([]byte("other"))
	if bytes.Equal(leaf[:], other[:]) {
		t.Fatal("distinct leaves collided")
	}
}

func TestDraftCumulativeVectors(t *testing.T) {
	const size = 130
	tree := sampleTree(t, size)
	roll := map[string]hashWriter{
		"subtree_hash": {h: sha256.New()},
		"inclusion":    {h: sha256.New()},
		"consistency":  {h: sha256.New()},
		"covering":     {h: sha256.New()},
	}
	for end := uint64(0); end <= size; end++ {
		for start := uint64(0); start <= end; start++ {
			left, right, err := Cover(start, end)
			if err != nil {
				t.Fatal(err)
			}
			roll["covering"].write(fmt.Sprintf("[%d, %d) [%d, %d)\n", left.Start, left.End, right.Start, right.End))
			if !ValidSubtree(start, end) {
				continue
			}
			subtree, err := tree.SubtreeHash(start, end)
			if err != nil {
				t.Fatal(err)
			}
			roll["subtree_hash"].write(fmt.Sprintf("[%d, %d) %x\n", start, end, subtree))
			for index := start; index < end; index++ {
				path, err := tree.InclusionProof(start, end, index)
				if err != nil {
					t.Fatal(err)
				}
				line := fmt.Sprintf("%d [%d, %d)", index, start, end)
				for _, node := range path {
					line += fmt.Sprintf(" %x", node)
				}
				roll["inclusion"].write(line + "\n")
			}
		}
	}
	for n := uint64(0); n <= size; n++ {
		for end := uint64(0); end <= n; end++ {
			for start := uint64(0); start <= end; start++ {
				if !ValidSubtree(start, end) {
					continue
				}
				path, err := tree.ConsistencyProof(start, end, n)
				if err != nil {
					t.Fatal(err)
				}
				line := fmt.Sprintf("[%d, %d) %d", start, end, n)
				for _, node := range path {
					line += fmt.Sprintf(" %x", node)
				}
				roll["consistency"].write(line + "\n")
			}
		}
	}
	expected := map[string]string{
		"subtree_hash": "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81",
		"inclusion":    "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f",
		"consistency":  "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74",
		"covering":     "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0",
	}
	for name, want := range expected {
		if got := roll[name].sum(); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
}

type hashWriter struct{ h hash.Hash }

func (w hashWriter) write(s string) {
	if _, err := w.h.Write([]byte(s)); err != nil {
		panic(err) // SHA-256's Write cannot fail.
	}
}
func (w hashWriter) sum() string { return fmt.Sprintf("%x", w.h.Sum(nil)) }
