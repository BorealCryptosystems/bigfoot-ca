// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"encoding/hex"
	"math/bits"
	"slices"
	"testing"
)

func TestPartitionWindows(t *testing.T) {
	o := partitionOracle{}
	// The sequence includes an older head at an implicit prefix boundary.
	positions := []uint64{41, 64, 83, 89, 100, 155, 159, 189, 207, 271, 323, 345, 399, 421, 511}
	for _, width := range []int{4, 12} {
		for _, invalid := range [][]uint64{nil, make([]uint64, MaxPartitionCuts+1), {0}, {1, 1}, {4, 3}, {1, MaxTreeSize + 1}} {
			if _, err := WindowCuts(invalid, width); err == nil {
				t.Fatal("invalid window")
			}
		}
		for i, n := range positions {
			cuts, err := WindowCuts(positions[:i+1], width)
			if err != nil || !slices.Equal(cuts, append([]uint64{0}, positions[max(0, i-width):i+1]...)) {
				t.Fatal("window bounds", i, width, err)
			}
			p := partitionFor(t, cuts, o.read)
			top := o.mth(0, n)
			for missed := range i {
				h := positions[i-1-missed]
				err = p.Verify(h, o.mth(0, h), n, top)
				// Independently enumerate prefix endpoints by removing the
				// lowest set bit from the leading cut.
				available := missed < width
				for end := cuts[1]; end > 0; end -= 1 << bits.TrailingZeros64(end) {
					available = available || end == h
				}
				if available && err != nil || !available && err != ErrRange {
					t.Fatal("coverage", width, i, missed, err)
				}
			}
			// All nodes, including those unrelated to a particular reader cut,
			// must be checked before a request for more specific data.
			for k := range p.Hashes {
				p.Hashes[k][0] ^= 1
				for _, h := range []uint64{positions[0], cuts[1], n} {
					if p.Verify(h, o.mth(0, h), n, top) != ErrProof {
						t.Fatal("ignored window corruption", i, k, h)
					}
				}
				p.Hashes[k][0] ^= 1
			}
		}
	}
	for _, width := range []int{-1, 0, 1, 5, 13, 288} {
		if _, err := WindowCuts(positions, width); err == nil {
			t.Fatal("unspecified window", width)
		}
	}
}

func maskFor(sizes ...uint64) (out [64]byte) {
	for _, v := range sizes {
		offset := v % 512
		out[offset/8] |= 1 << (offset % 8)
	}
	return out
}

func TestPartitionHistoricalCohorts(t *testing.T) {
	for _, example := range []struct {
		n, floor uint64
		mask     [64]byte
		active   bool
	}{
		{1024, 0, [64]byte{}, false},
		{1024, 0, maskFor(512), false},
		{516, 0, maskFor(512, 513, 514), false},
		{516, 0, maskFor(512, 513, 514, 515), true},
		{1024, 0, maskFor(512, 519, 520, 767, 768, 1023), true},
		{1025, 1021, maskFor(1021, 1022), false},
		{1025, 1020, maskFor(1020, 1023), true},
	} {
		n, floor, m := example.n, example.floor, example.mask
		active, err := ActiveCompact(n, floor, 1, m)
		if err != nil || active != example.active {
			t.Fatal("cohort", n, floor, err)
		}
		if _, err := ArchiveCuts(1, n, floor, m, true); (err == nil) != active {
			t.Fatal("unavailable compact")
		}
		for h := max(512, floor); h < min(1024, n); h++ {
			compact, err := UseCompact(h, n, floor, m)
			if err != nil || compact != (active && m[h%512/8]&(1<<(h%8)) != 0) {
				t.Fatal("wrong mode", h, err)
			}
		}
	}
	// Zero is not a historical starting size, even when a block starts at zero.
	if active, err := ActiveCompact(4, 0, 0, maskFor(1, 3)); err != nil || active {
		t.Fatal("empty history counted")
	}
	if _, err := ArchiveCuts(0, 4, 0, maskFor(0, 1), false); err != ErrProof {
		t.Fatal("invalid zero bit")
	}
	for _, bad := range []uint64{512, 529, 540, 1023} {
		m := maskFor(533, 534, bad)
		if _, err := ArchiveCuts(1, 540, 530, m, false); err != ErrProof {
			t.Fatal("universal masked malformed bitmap", bad)
		}
		if _, err := UseCompact(539, 540, 530, m); err != ErrProof {
			t.Fatal("malformed bitmap", bad)
		}
	}
	for _, j := range []uint64{1, MaxTreeSize/512 + 1, ^uint64(0)} {
		if _, err := ArchiveCuts(j, 512, 0, [64]byte{}, false); err != ErrRange {
			t.Fatal("block overflow")
		}
	}
	for _, h := range []uint64{0, 1, 16, 18, MaxTreeSize + 1} {
		if _, err := UseCompact(h, 18, 17, [64]byte{}); err != ErrRange {
			t.Fatal("request outside coverage")
		}
	}
	if _, err := ArchiveCuts(0, MaxTreeSize+1, 0, [64]byte{}, false); err != ErrRange {
		t.Fatal("target overflow")
	}
}

func TestPartitionArchiveGeometry(t *testing.T) {
	o := partitionOracle{}
	for _, pair := range [][2]uint64{{0, 2}, {0, 255}, {256, 512}, {511, 512}, {512, 513}, {516, 799}, {777, 1024}, {777, 1201}} {
		floor, n := pair[0], pair[1]
		j := floor / 512
		b := min((j+1)*512, n)
		cuts, err := ArchiveCuts(j, n, floor, [64]byte{}, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range []uint64{b, b + (n-b)/2, n} {
			targetCuts := cuts
			if b < l && l < n {
				targetCuts = append(slices.Clone(cuts[:len(cuts)-1]), l, n)
			}
			p := partitionFor(t, targetCuts, o.read)
			for h := max(1, floor); h < b; h++ {
				if err := p.Verify(h, o.mth(0, h), n, o.mth(0, n)); err != nil {
					t.Fatal("pruned block or numeric split", floor, n, h, l, err)
				}
			}
		}
	}
}

func partitionHex(t *testing.T, value string) Hash {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 32 {
		t.Fatal("bad hash vector")
	}
	return Hash(raw)
}

func TestPartitionAnnualVector(t *testing.T) {
	const a, b, n uint64 = 524288, 524800, 5500000
	m := maskFor(524305, 524353, 524400, 524448, 524495, 524543, 524590, 524638, 524686, 524733, 524781)
	if hex.EncodeToString(m[:]) != "00000200000000000200000000000100000000000100000000800000000000800000000000400000000000400000000000400000000000200000000000200000" || m[14] != 1 {
		t.Fatal("bitmap")
	}
	target := partitionHex(t, "2df240105f91bbe86f66efc6542fac4bc7c2ddfa96c82c6b8e56b8336a2b5e0b")
	// Cache only the requested nodes. Evaluate each underlying perfect tree
	// recursively, without retaining millions of synthetic inputs.
	coarse, inner := partitionOracle{}, partitionOracle{}
	read := func(lo, hi uint64) (Hash, error) {
		if a <= lo && hi <= b {
			return inner.read(lo, hi)
		}
		k := Interval{lo, hi}
		if value, ok := coarse[k]; ok {
			return value, nil
		}
		value, err := partitionOracle(nil).read(lo, hi)
		if err == nil {
			coarse[k] = value
		}
		return value, err
	}
	var byMode [2]Partition
	for i, compact := range []bool{false, true} {
		cuts, err := ArchiveCuts(a/512, n, 0, m, compact)
		if err != nil {
			t.Fatal(err)
		}
		p := partitionFor(t, cuts, read)
		expected := 512
		if compact {
			expected = 59
		}
		if len(p.Hashes) != 1+expected+22 || (64+len(p.Hashes)*32) != []int{17184, 2688}[i] || p.VerifyTarget(n, target) != nil {
			t.Fatal("unexpected direct partition", compact, len(p.Hashes))
		}
		byMode[i] = p
	}
	comparePartitionVector(t, "universal", byMode[0])
	comparePartitionVector(t, "compact", byMode[1])
	if !slices.Equal(byMode[0].Hashes[513:], byMode[1].Hashes[60:]) {
		t.Fatal("different direct suffix")
	}
	if len(coarse) != 23 {
		t.Fatal("unexpected prefix/suffix coverage", len(coarse))
	}
	// a is a power of two. Compute the 512 expected prefix roots by
	// independently splitting at a, without a compact frontier.
	roots := map[uint64]Hash{a: coarse[Interval{0, a}]}
	for h := a + 1; h < b; h++ {
		roots[h] = NodeHash(roots[a], inner.mth(a, h))
	}
	for h, want := range map[uint64]string{
		a:      "d5625676231738c4ad23753ac0b3d2b7e7a84e117adab08414e3914aded38af7",
		524400: "08235a5b7107dd89b7849e67e78a196228b61824181ee679ea7d8be1d25c8cf4",
		524401: "69ae9c29ea297076cdb07ecd6f4c7c9d388e1822e78b257bc4e55c9d3a05ddaf",
	} {
		if roots[h] != partitionHex(t, want) {
			t.Fatal("wrong historical root", h)
		}
	}
	for _, bitmap := range [][64]byte{m, {}} {
		var modes [2]int
		for h := a; h < b; h++ {
			compact, err := UseCompact(h, n, 0, bitmap)
			if err != nil {
				t.Fatal(err)
			}
			i := 0
			if compact {
				i = 1
			}
			modes[i]++
			p := byMode[i]
			if err := p.Verify(h, roots[h], n, target); err != nil {
				t.Fatal(h, err)
			}
			for k := range p.Hashes {
				// Exhaust every component for both marked and unmarked
				// boundaries and their neighbours, including the first and
				// last valid size. Check the prefix, first interior node
				// and final suffix on every other starting size.
				if k > 1 && k < len(p.Hashes)-1 && h != a && h != b-1 && h != 524304 && h != 524305 && h != 524400 && h != 524401 && h != 524781 {
					continue
				}

				p.Hashes[k][0] ^= 1
				if p.Verify(h, roots[h], n, target) != ErrProof {
					t.Fatal("altered complete partition", k, h)
				}
				p.Hashes[k][0] ^= 1
			}
		}
		if bitmap == m && modes != [2]int{501, 11} || bitmap != m && modes != [2]int{512, 0} {
			t.Fatal(modes)
		}
		t.Logf("compact=%d universal=%d, prefix, first interior and final suffix rejected after mutation for all 512 starts", modes[1], modes[0])
	}
}

func TestPartitionEncodedWindows(t *testing.T) {
	var positions []uint64
	for i := uint64(105120 - 12); i <= 105120; i++ {
		positions = append(positions, 500000+i*5000000/105120)
	}
	cache := partitionOracle{}
	read := func(lo, hi uint64) (Hash, error) {
		k := Interval{lo, hi}
		if h, ok := cache[k]; ok {
			return h, nil
		}
		h, err := partitionOracle(nil).read(lo, hi)
		if err == nil {
			cache[k] = h
		}
		return h, err
	}
	for _, tc := range []struct {
		width int
		name  string
	}{{4, "short"}, {12, "window"}} {
		cuts, err := WindowCuts(positions, tc.width)
		if err != nil {
			t.Fatal(err)
		}
		comparePartitionVector(t, tc.name, partitionFor(t, cuts, read))
	}
}

func FuzzPartitionBounds(f *testing.F) {
	f.Add(uint64(1), uint64(0), uint64(8), []byte{0x6})
	f.Add(MaxTreeSize-1, MaxTreeSize-256, MaxTreeSize, []byte{})
	f.Add(^uint64(0), uint64(0), uint64(0), []byte{0xff})
	f.Fuzz(func(t *testing.T, h, floor, n uint64, raw []byte) {
		var mask [64]byte
		copy(mask[:], raw)
		use, err := UseCompact(h, n, floor, mask)
		if err != nil {
			return
		}
		cuts, err := ArchiveCuts(h/512, n, floor, mask, use)
		if err != nil || !slices.Contains(cuts, h) || cuts[len(cuts)-1] != n {
			t.Fatal("inconsistent decision")
		}
		if count, err := PartitionHashCount(cuts); err != nil || count > 656 {
			t.Fatal("hash budget")
		}
	})
}
