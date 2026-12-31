// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"os"
	"path/filepath"
	"testing"
)

func TestPartitionExtendBounds(t *testing.T) {
	for _, x := range [][2]uint64{{^uint64(0), 1 << 47}, {9, 8}, {0, MaxTreeSize + 1}, {1 << 63, ^uint64(0)}, {^uint64(0), ^uint64(0)}} {
		if _, err := ExtendFrontier(x[0], Hash{}, make([]Hash, bits.OnesCount64(x[0])), x[1], Hash{}, nil); err != ErrProof {
			t.Fatal(x)
		}
	}
	var nodes [48]Hash
	for i := range nodes {
		nodes[i] = LeafHash([]byte{byte(i)})
	}
	root := nodes[47]
	for i := 46; i >= 0; i-- {
		root = NodeHash(nodes[i], root)
	}
	if _, err := ExtendFrontier(MaxTreeSize, root, nodes[:], MaxTreeSize, root, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtendFrontier(MaxTreeSize-1, nodes[0], nodes[:47], MaxTreeSize, root, nodes[47:]); err != ErrProof {
		t.Fatal("wrong prior root")
	}
	extended, err := ExtendFrontier(0, EmptyHash(), nil, MaxTreeSize, root, nodes[:])
	if err != nil || len(extended) != 48 {
		t.Fatal("maximum frontier", err)
	}
}

func TestPartitionArchivePublicShape(t *testing.T) {
	o := partitionOracle{}
	n, h := uint64(100), uint64(19)
	target, old := o.mth(0, n), o.mth(0, h)
	m := maskFor(h, 63)
	p := partitionFor(t, []uint64{0, h, n}, o.read)
	if p.Verify(h, old, n, target) != nil || p.VerifyArchive(h, old, n, target, 0, m, true) != ErrProof {
		t.Fatal("personalized compact")
	}
	for _, compact := range []bool{true, false} {
		cuts, err := ArchiveCuts(0, n, 0, m, compact)
		if err != nil {
			t.Fatal(err)
		}
		p := partitionFor(t, cuts, o.read)
		start := h
		if !compact {
			start++
		}
		if p.VerifyArchive(start, o.mth(0, start), n, target, 0, m, compact) != nil ||
			p.VerifyArchive(start, o.mth(0, start), n, target, 0, m, !compact) != ErrProof {
			t.Fatal("cohort mismatch")
		}
	}
}

// Compare actual BuildPartition output byte for byte with the Python
// oracle. The nested crypto module has no dependency on the LDP codec.
func comparePartitionVector(t *testing.T, name string, p Partition) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "mtc-continuity", "vectors", name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	if name != "short" {
		if len(raw) < 112 {
			t.Fatal("short object", name)
		}
		raw = raw[112:]
	}
	if len(raw) != 5+len(p.Cuts)*6+len(p.Hashes)*32 || raw[0] != p.Version || int(binary.BigEndian.Uint16(raw[1:])) != len(p.Cuts) {
		t.Fatal(name, "shape")
	}
	raw = raw[3:]
	for i, cut := range p.Cuts {
		if binary.BigEndian.Uint64(raw)>>16 != cut {
			t.Fatal(name, "cut", i)
		}
		raw = raw[6:]
	}
	if int(binary.BigEndian.Uint16(raw)) != len(p.Hashes) {
		t.Fatal(name, "hash count")
	}
	raw = raw[2:]
	for i, h := range p.Hashes {
		if Hash(raw[:32]) != h {
			t.Fatal(name, "hash", i)
		}
		raw = raw[32:]
	}
}

func FuzzPartitionVerify(f *testing.F) {
	f.Add(uint8(1), make([]byte, 8), []byte{}, uint64(0), uint64(0))
	f.Add(uint8(1), binary.BigEndian.AppendUint64(make([]byte, 8), 1), make([]byte, 32), uint64(0), uint64(1))
	f.Add(uint8(0), []byte{1}, []byte{2}, ^uint64(0), ^uint64(0))
	f.Add(uint8(1), make([]byte, 8*(MaxPartitionCuts+1)), make([]byte, 32*(MaxPartitionHashes+1)), uint64(2), uint64(1))
	for code := uint8(2); code <= 4; code++ {
		f.Add(code, []byte{}, []byte{1, 2, 3}, uint64(3), uint64(19))
	}
	f.Fuzz(func(t *testing.T, v uint8, cuts, raw []byte, h, n uint64) {
		fuzzCompletePartition(t, v, raw, n)
		p := Partition{Version: v, Cuts: make([]uint64, min(len(cuts)/8, MaxPartitionCuts+1)), Hashes: make([]Hash, min(len(raw)/32, MaxPartitionHashes+1))}
		for i := range p.Cuts {
			p.Cuts[i] = binary.BigEndian.Uint64(cuts[i*8:])
		}
		for i := range p.Hashes {
			copy(p.Hashes[i][:], raw[i*32:(i+1)*32])
		}
		count, shape := PartitionHashCount(p.Cuts)
		calls := 0
		_, buildErr := BuildPartition(p.Cuts, func(a, b uint64) (Hash, error) {
			calls++
			if calls > MaxPartitionHashes || b <= a || bits.OnesCount64(b-a) != 1 || a%(b-a) != 0 {
				t.Fatal("reader contract")
			}
			return Hash{}, nil
		})
		if shape != buildErr || calls != count {
			t.Fatal("unbounded or partial read")
		}
		old, target := Hash{}, Hash{}
		if h == 0 {
			old = EmptyHash()
		}
		if n == 0 {
			target = EmptyHash()
		}
		err := p.Verify(h, old, n, target)
		_, cacheErr := p.FrontierAt(h, old, n, target)
		if err != cacheErr || err == nil && (shape != nil || v != 1 || count != len(p.Hashes) || h > n || p.Cuts[len(p.Cuts)-1] != n) {
			t.Fatal("invalid proof accepted")
		}
		pivot := min(len(p.Hashes), bits.OnesCount64(h))
		if out, e := ExtendFrontier(h, old, p.Hashes[:pivot], n, target, p.Hashes[pivot:]); e == nil && (h > n || n > MaxTreeSize || len(out) != bits.OnesCount64(n)) {
			t.Fatal("frontier bounds")
		}
	})
}

func TestPartitionAuthenticatedExtent(t *testing.T) {
	o := partitionOracle{}
	p := partitionFor(t, []uint64{0, 5, 8}, o.read)
	for _, n := range []uint64{7, 9} {
		old, target := o.mth(0, 5), o.mth(0, 8)
		if p.Verify(5, old, n, target) != ErrProof {
			t.Fatalf("accepted prefix with wrong target size %d", n)
		}
		if out, err := p.FrontierAt(5, old, n, target); err != ErrProof || out != nil {
			t.Fatal("frontier exposed for wrong size", n)
		}
	}
}

func TestPartitionArchiveCoverage(t *testing.T) {
	const floor, n = 600, 1100
	o := partitionOracle{}
	m := maskFor(601, 798, 921)
	top := o.mth(0, n)
	for _, compact := range []bool{false, true} {
		cuts, err := ArchiveCuts(1, n, floor, m, compact)
		if err != nil {
			t.Fatal(err)
		}
		p := partitionFor(t, cuts, o.read)
		h := uint64(floor)
		if compact {
			h++
		}
		old := o.mth(0, h)
		if p.VerifyArchive(h, old, n, top, floor, m, compact) != nil {
			t.Fatal("direct archive")
		}
		for _, unsupported := range []uint64{0, floor - 1, n, n + 1} {
			if p.VerifyArchive(unsupported, Hash{}, n, top, floor, m, compact) != ErrRange {
				t.Fatal("outside coverage", unsupported)
			}
		}
		malformed := m
		malformed[0] |= 1
		if p.VerifyArchive(h, old, n, top, floor, malformed, compact) != ErrProof {
			t.Fatal("malformed mask")
		}
		via := append([]uint64(nil), cuts[:len(cuts)-1]...)
		indirect := partitionFor(t, append(via, 1054, n), o.read)
		if indirect.Verify(h, old, n, top) != nil || indirect.VerifyArchive(h, old, n, top, floor, m, compact) != ErrProof {
			t.Fatal("numeric split outside the direct profile")
		}
	}
}

// reduceTestLeaves uses recursive forward splitting, independent of both
// the aligned range walk and the frontier reducer in production.
func reduceTestLeaves(leaves []Hash) Hash {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
	l, r := reduceTestLeaves(leaves[:k]), reduceTestLeaves(leaves[k:])
	var b [65]byte
	b[0] = 1
	copy(b[1:], l[:])
	copy(b[33:], r[:])
	return sha256.Sum256(b[:])
}

// Every fuzz case also exercises a successful multi-node transition with
// independent roots. Flags choose one corruption, an unavailable internal
// cut, or a clean verification.
func fuzzCompletePartition(t *testing.T, flags uint8, raw []byte, seed uint64) {
	t.Helper()
	n := uint64(6) + seed%27
	h := uint64(3)
	leaves := make([]Hash, n)
	for i := range leaves {
		if len(raw) > 0 {
			leaves[i] = sha256.Sum256([]byte{0, raw[i%len(raw)], byte(i)})
		} else {
			leaves[i] = sha256.Sum256([]byte{0, byte(i)})
		}
	}
	p := partitionFor(t, []uint64{0, h, n}, func(a, b uint64) (Hash, error) { return reduceTestLeaves(leaves[a:b]), nil })
	old, target := reduceTestLeaves(leaves[:h]), reduceTestLeaves(leaves)
	if p.Verify(h, old, n, target) != nil {
		t.Fatal("independent target")
	}
	const prefix = 2
	if _, err := ExtendFrontier(h, old, p.Hashes[:prefix], n, target, p.Hashes[prefix:]); err != nil {
		t.Fatal("independent extension", err)
	}
	var want error
	switch flags % 5 {
	case 0:
		h, old = 1, leaves[0]
		want = ErrRange
	case 1:
		old = flip(old)
		want = ErrProof
	case 2:
		target = flip(target)
		want = ErrProof
	case 3:
		p.Hashes[seed%uint64(len(p.Hashes))][0] ^= 1
		want = ErrProof
	}
	if got := p.Verify(h, old, n, target); got != want {
		t.Fatal("altered root or partition", got, want)
	}
	if want != ErrRange {
		if _, err := ExtendFrontier(h, old, p.Hashes[:prefix], n, target, p.Hashes[prefix:]); err != want {
			t.Fatal("extension mutation", err, want)
		}
	}
}
