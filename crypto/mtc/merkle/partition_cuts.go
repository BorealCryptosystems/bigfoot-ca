// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

// WindowCuts returns the prefix cut and up to count consecutive transitions
// ending at the latest published size. Positions are the strictly increasing
// nonzero sizes, with re-attestations already coalesced at publication. A caller
// retaining a longer history can supply just its last count+1 positions.
// Even an earlier size may verify if it is an endpoint of a perfect node
// in the common prefix. No reader can split such a node from its hash.
func WindowCuts(positions []uint64, count int) ([]uint64, error) {
	if count != 4 && count != 12 || len(positions) == 0 || len(positions) > MaxPartitionCuts {
		return nil, ErrRange
	}
	var previous uint64
	for _, n := range positions {
		if n <= previous || n > MaxTreeSize {
			return nil, ErrRange
		}
		previous = n
	}
	return append([]uint64{0}, positions[max(0, len(positions)-count-1):]...), nil
}

// historicalRange excludes the empty checkpoint and the target itself
// from the two cohorts. Coordinates are uint64 so that an exclusive upper
// bound of 2^48 is representable before clipping to the target.
func historicalRange(n, floor, j uint64, bitmap [64]byte) (a, b uint64, active bool, err error) {
	if n == 0 || n > MaxTreeSize || j > MaxTreeSize/512 {
		return 0, 0, false, ErrRange
	}
	lo := 512 * j
	a, b = max(lo, floor), min(lo+512, n)
	if max(1, a) >= b {
		return 0, 0, false, ErrRange
	}
	var marked uint64
	for pos := lo; pos < lo+512; pos++ {
		if !markedPosition(pos, bitmap) {
			continue
		}
		if pos == 0 || pos < a || pos >= b {
			return 0, 0, false, ErrProof
		}
		marked++
	}
	unmarked := b - max(a, 1) - marked
	return a, b, marked >= 2 && unmarked != 1, nil
}

func markedPosition(size uint64, bitmap [64]byte) bool {
	offset := size % 512
	return bitmap[offset/8]&(1<<(offset%8)) != 0
}

// ActiveCompact determines whether a whole block may offer compact
// partitions. Neither mode may single out one eligible historical size.
func ActiveCompact(n, floor, j uint64, bitmap [64]byte) (bool, error) {
	_, _, active, err := historicalRange(n, floor, j, bitmap)
	return active, err
}

// UseCompact is a local decision. A zero mask (including a declared
// unavailable index) chooses a universal block for every covered prefix.
func UseCompact(h, n, floor uint64, bitmap [64]byte) (bool, error) {
	if h == 0 || h >= n || h < floor {
		return false, ErrRange
	}
	active, err := ActiveCompact(n, floor, h/512, bitmap)
	return active && markedPosition(h, bitmap), err
}

// ArchiveCuts returns cuts for the complete public partition, including
// CR(0,a) and CR(b,n). The bitmap is never consulted to establish trust.
func ArchiveCuts(j, n, floor uint64, bitmap [64]byte, compact bool) ([]uint64, error) {
	a, b, active, err := historicalRange(n, floor, j, bitmap)
	if err != nil {
		return nil, err
	}
	if compact && !active {
		return nil, ErrRange
	}
	cuts := make([]uint64, 1, int(b-a)+3)
	if a != 0 {
		cuts = append(cuts, a)
	}
	for x := a + 1; x < b; x++ {
		if !compact || markedPosition(x, bitmap) {
			cuts = append(cuts, x)
		}
	}
	cuts = append(cuts, b)
	if b < n {
		cuts = append(cuts, n)
	}
	return cuts, nil
}
