// Copyright 2027 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/bits"
	"os"
	"slices"
	"testing"
)

// The original APIs reject both contradictory and insufficient evidence.
// Consumers relying on this boolean or error contract must keep doing so.
func TestPrefixComparisonContracts(t *testing.T) {
	tree, err := NewTree([][]byte{{'A'}, {'B'}, {'C'}, {'D'}, {'E'}}, 5)
	if err != nil {
		t.Fatal(err)
	}
	target := tree.Root()
	x := NodeHash(NodeHash(LeafHash([]byte("A")), LeafHash([]byte("B"))), LeafHash([]byte("G")))
	path, err := tree.ConsistencyProof(0, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	p := partitionFor(t, []uint64{0, 3, 4, 5}, tree.SubtreeHash)
	for name, root := range map[string]Hash{"bound": target, "damaged": flip(target)} {
		t.Run(name, func(t *testing.T) {
			if VerifyConsistency(5, 0, 3, path, x, root) {
				t.Fatal("mismatch accepted")
			}
			if _, err := p.FrontierAt(3, x, 5, root); err != ErrProof {
				t.Fatalf("mismatch returned %v", err)
			}
			t.Log("VerifyConsistency rejected, FrontierAt returned ErrProof")
		})
	}
}

func TestPrefixVectors(t *testing.T) {
	var file struct {
		Roots map[string]struct {
			Size   uint64
			Leaves string
			Root   string `json:"root_hex"`
		}
		Comparisons []struct {
			Case, Smaller, Larger, Expected string
			Candidate                       string   `json:"candidate_root_id"`
			Path                            []string `json:"proof_hex"`
			Derived                         string   `json:"expected_verified_prefix_hex"`
		}
	}
	data, err := os.ReadFile("testdata/prefix-vectors-r4.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Comparisons) != 25 {
		t.Fatal("invalid prefix vectors", err)
	}
	for id, entry := range file.Roots {
		var leaves []Hash
		for _, ch := range []byte(entry.Leaves) {
			leaves = append(leaves, sha256.Sum256([]byte{0, ch}))
		}
		if len(leaves) == 0 || uint64(len(leaves)) != entry.Size || reduceTestLeaves(leaves) != partitionHex(t, entry.Root) {
			t.Fatal("independent root mismatch", id)
		}
	}
	for _, c := range file.Comparisons {
		t.Run(c.Case, func(t *testing.T) {
			s, n := file.Roots[c.Smaller], file.Roots[c.Larger]
			old, target := partitionHex(t, s.Root), partitionHex(t, n.Root)
			if s.Size == n.Size {
				if len(c.Path) != 0 || c.Derived != "" || old == target || c.Expected != "conflict" {
					t.Fatal("expected direct conflict")
				}
				return
			}
			seed := old
			if c.Candidate != "" {
				candidate := file.Roots[c.Candidate]
				if candidate.Size != s.Size {
					t.Fatal("wrong candidate size")
				}
				seed = partitionHex(t, candidate.Root)
			}
			var path []Hash
			for _, h := range c.Path {
				path = append(path, partitionHex(t, h))
			}
			got, err := PrefixRoot(s.Size, n.Size, path, seed, target)
			if c.Expected == "insufficient" {
				if err != ErrProof || got != (Hash{}) || c.Derived != "" {
					t.Fatal("unbound root", err)
				}
				return
			}
			if err != nil || got != partitionHex(t, c.Derived) {
				t.Fatal("derived prefix", err)
			}
			if c.Expected != "consistent" && c.Expected != "conflict" || (got == old) != (c.Expected == "consistent") {
				t.Fatal("wrong comparison")
			}
			if !VerifyConsistency(n.Size, 0, s.Size, path, got, target) {
				t.Fatal("unverifiable witness")
			}
		})
	}
}

func TestPartitionPrefixProof(t *testing.T) {
	o := partitionOracle{}
	for n := uint64(2); n <= 129; n++ {
		top := o.mth(0, n)
		cuts := []uint64{0}
		for x := uint64(3); x < n; x += 7 {
			cuts = append(cuts, x)
		}
		cuts = append(cuts, n)
		p := partitionFor(t, cuts, o.read)
		for s := uint64(1); s < n; s++ {
			old := o.mth(0, s)
			path := o.direct(0, s, n, true, nil)
			bound, err := PrefixRoot(s, n, path, flip(old), top)
			if bits.OnesCount64(s) == 1 {
				if err != ErrProof || bound != (Hash{}) {
					t.Fatalf("unverified seed at %d/%d", s, n)
				}
			} else if err != nil || bound != old {
				t.Fatalf("independent prefix at %d/%d", s, n)
			}
			got, proof, err := p.PrefixProof(s, n, top)
			if p.Verify(s, old, n, top) == ErrRange {
				if err != ErrRange || got != (Hash{}) || proof != nil {
					t.Fatalf("hidden cut at %d/%d", s, n)
				}
				continue
			}
			if err != nil || old != got || !slices.Equal(proof, path) {
				t.Fatalf("witness at %d/%d: %v", s, n, err)
			}
			proof[0][0] ^= 1
			if p.Verify(s, old, n, top) != nil {
				t.Fatal("proof aliases partition")
			}
		}
	}
}

func TestPrefixBounds(t *testing.T) {
	o := partitionOracle{}
	target := o.mth(0, 5)
	p := partitionFor(t, []uint64{0, 4, 5}, o.read)
	for _, s := range []uint64{0, 3, 5, 6, MaxTreeSize, 1 << 63} {
		if _, _, err := p.PrefixProof(s, 5, target); err != ErrRange {
			t.Fatal("invalid cut", s, err)
		}
		if _, _, err := p.PrefixProof(s, 5, flip(target)); err != ErrProof {
			t.Fatal("invalid target", s, err)
		}
	}
	for _, bad := range []Partition{
		{},
		{2, p.Cuts, p.Hashes},
		{1, []uint64{0, 4, 4}, p.Hashes},
		{1, p.Cuts, p.Hashes[:1]},
		{1, p.Cuts, append(slices.Clone(p.Hashes), Hash{})},
		{1, []uint64{0, 4, 6}, p.Hashes},
	} {
		if _, proof, err := bad.PrefixProof(4, 5, target); err != ErrProof || proof != nil {
			t.Fatal("invalid partition shape", err)
		}
	}
	for _, r := range [][2]uint64{{0, 1}, {3, 3}, {4, 3}, {1, 1 << 48}, {1 << 63, ^uint64(0)}} {
		if _, err := PrefixRoot(r[0], r[1], nil, target, target); err != ErrProof {
			t.Fatal("invalid range", r)
		}
	}
	if _, err := PrefixRoot(3, 5, make([]Hash, 97), Hash{}, target); err != ErrProof {
		t.Fatal("oversize proof")
	}
	if !VerifyConsistency(5, 0, 0, nil, EmptyHash(), target) {
		t.Fatal("permitted empty prefix")
	}
}

func TestPrefixSparseTargets(t *testing.T) {
	// An offline node source supplies only the requested commitments.
	// The last node is distinct for each of the two trees.
	for _, size := range [][3]uint64{{900000, 950000, 1000000}, {1<<46 - 1, 1 << 47, MaxTreeSize}, {1, MaxTreeSize - 1, MaxTreeSize}} {
		h, p, n := size[0], size[1], size[2]
		var first Hash
		for branch := range byte(2) {
			// Seed only aligned complete nodes in the recursive oracle.
			o := partitionOracle{}
			partition := partitionFor(t, []uint64{0, h, p, n}, func(a, b uint64) (Hash, error) {
				var key [17]byte
				binary.BigEndian.PutUint64(key[:], a)
				binary.BigEndian.PutUint64(key[8:], b)
				if b == n {
					key[16] = branch
				}
				value := sha256.Sum256(key[:])
				o[Interval{a, b}] = value
				return value, nil
			})
			if len(partition.Hashes) > 48+2*96 {
				t.Fatal("excessive reads")
			}
			target := o.mth(0, n)
			if branch == 0 {
				first = target
			} else if target == first {
				t.Fatal("identical targets")
			}
			for _, s := range []uint64{h, p} {
				got, proof, err := partition.PrefixProof(s, n, target)
				if err != nil || got != o.mth(0, s) || !slices.Equal(proof, o.direct(0, s, n, true, nil)) {
					t.Fatal("inconsistent sparse proof", s, n, err)
				}
			}
		}
	}
}
