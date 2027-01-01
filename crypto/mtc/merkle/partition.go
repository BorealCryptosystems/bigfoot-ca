// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"math/bits"
	"slices"
)

const (
	// MaxPartitionCuts fits zero, a prefix endpoint, 512 leaf endpoints
	// and two suffix cuts for a numeric landmark and the target. The
	// direct archive layout uses at most 515, omitting the landmark.
	// The generic Partition can represent the optional numeric split,
	// but VerifyArchive and this distribution profile permit direct only.
	MaxPartitionCuts = 516
	// MaxPartitionHashes fits a 48-node prefix plus twelve compact ranges.
	MaxPartitionHashes = 48 + 12*96
)

// Partition is a complete prefix split at strictly increasing sizes starting
// with zero. For each consecutive pair, Hashes carries the maximal aligned
// perfect subtrees in left-to-right order. No individual node level or
// instruction is taken from the peer. The caller authenticates both roots.
type Partition struct {
	Version uint8
	Cuts    []uint64
	Hashes  []Hash
}

// compactWidth requires start < end <= MaxTreeSize. Zero is aligned to
// every width. Else both alignment and the remaining length limit the node.
func compactWidth(start, end uint64) uint64 {
	return 1 << min(bits.TrailingZeros64(start), bits.Len64(end-start)-1)
}

// PartitionHashCount validates a canonical list of cuts and computes its
// exact hash budget before allocating a proof or reading the journal.
func PartitionHashCount(cuts []uint64) (int, error) {
	if len(cuts) < 1 || len(cuts) > MaxPartitionCuts || cuts[0] != 0 {
		return 0, ErrRange
	}
	count := 0
	for i := 1; i < len(cuts); i++ {
		x, y := cuts[i-1], cuts[i]
		if y <= x || y > MaxTreeSize {
			return 0, ErrRange
		}
		for x < y {
			x += compactWidth(x, y)
			count++
			if count > MaxPartitionHashes {
				return 0, ErrLimit
			}
		}
	}
	return count, nil
}

// BuildPartition obtains each perfect node exactly once. The reader takes
// a half-open interval, e.g. Tree.SubtreeHash. On error no partial proof
// is returned. A single cut at zero encodes an empty prefix.
func BuildPartition(cuts []uint64, read func(start, end uint64) (Hash, error)) (Partition, error) {
	if read == nil || len(cuts) > MaxPartitionCuts {
		return Partition{}, ErrRange
	}
	owned := slices.Clone(cuts)
	count, err := PartitionHashCount(owned)
	if err != nil {
		return Partition{}, err
	}
	hashes := make([]Hash, 0, count)
	for i := 1; i < len(owned); i++ {
		for x, y := owned[i-1], owned[i]; x < y; {
			next := x + compactWidth(x, y)
			h, err := read(x, next)
			if err != nil {
				return Partition{}, err
			}
			hashes = append(hashes, h)
			x = next
		}
	}
	return Partition{Version: 1, Cuts: owned, Hashes: hashes}, nil
}

// frontier holds CR(0,size) from left to right, one node for each set bit.
// Append is only used for adjacent perfect nodes aligned at the current size.
type frontier struct {
	size  uint64
	nodes [48]Hash
}

func (f *frontier) appendNode(width uint64, h Hash) {
	used := bits.OnesCount64(f.size)
	for bit := width; f.size&bit != 0; bit <<= 1 {
		used--
		h = NodeHash(f.nodes[used], h)
	}
	f.nodes[used] = h
	f.size += width
}

func (f *frontier) root() Hash {
	i := bits.OnesCount64(f.size) - 1
	if i < 0 {
		return EmptyHash()
	}
	h := f.nodes[i]
	for i > 0 {
		i--
		h = NodeHash(f.nodes[i], h)
	}
	return h
}

// VerifyTarget checks the entire partition, including ranges preceding
// a potential local cut. It does not establish continuity by itself.
func (p Partition) VerifyTarget(n uint64, target Hash) error {
	_, err := p.FrontierAt(0, EmptyHash(), n, target)
	return err
}

// Verify checks that the authenticated target contains the exact smaller
// prefix. ErrRange means a valid target cannot supply the requested cut.
// A corrupt partition always yields ErrProof even when a cut is absent.
// Use VerifyArchive to require the public mask and archived cohort cuts.
// Verify alone has no knowledge of the caller's distribution policy.
func (p Partition) Verify(h uint64, old Hash, n uint64, target Hash) error {
	_, err := p.FrontierAt(h, old, n, target)
	return err
}

func (p Partition) validShape(n uint64) bool {
	count, err := PartitionHashCount(p.Cuts)
	return err == nil && p.Version == 1 && p.Cuts[len(p.Cuts)-1] == n && count == len(p.Hashes)
}

// FrontierAt verifies both roots and returns an owned CR(0,h), suitable
// for a local cache bound by the caller to origin, generation, size and root.
// A cut inside a perfect subtree cannot be inferred from its root.
// For archival objects the caller must check VerifyArchive first.
func (p Partition) FrontierAt(h uint64, old Hash, n uint64, target Hash) ([]Hash, error) {
	if !p.validShape(n) {
		return nil, ErrProof
	}
	var f, cut frontier
	k := 0
	for _, end := range p.Cuts[1:] {
		for f.size < end {
			width := compactWidth(f.size, end)
			f.appendNode(width, p.Hashes[k])
			k++
			if f.size == h {
				cut = f
			}
		}
	}
	if f.root() != target {
		return nil, ErrProof
	}
	if cut.size != h {
		return nil, ErrRange
	}
	if cut.root() != old {
		return nil, ErrProof
	}
	return slices.Clone(cut.nodes[:bits.OnesCount64(h)]), nil
}

// ExtendFrontier verifies a cached CR(0,h) and appends CR(h,n) with
// exact node consumption. Neither frontier is an independent trust anchor.
func ExtendFrontier(h uint64, old Hash, cached []Hash, n uint64, target Hash, suffix []Hash) ([]Hash, error) {
	// The suffix cap only rejects oversized input early. It is redundant
	// for correctness: after at most 96 aligned nodes over the uint48
	// domain the loop has reached n and rejects any additional node.
	if h > n || n > MaxTreeSize || len(cached) != bits.OnesCount64(h) || len(suffix) > 96 {
		return nil, ErrProof
	}
	f := frontier{size: h}
	copy(f.nodes[:], cached)
	if f.root() != old {
		return nil, ErrProof
	}
	for _, node := range suffix {
		if f.size == n {
			return nil, ErrProof
		}
		f.appendNode(compactWidth(f.size, n), node)
	}
	if f.size != n || f.root() != target {
		return nil, ErrProof
	}
	return slices.Clone(f.nodes[:bits.OnesCount64(n)]), nil
}

// VerifyArchive ensures that an otherwise valid partition uses the exact
// direct archive cuts required by this reader's cohort. The descriptor and response
// status and mask must already agree. A failed check never selects a retry.
// Invalid local coverage (including h outside [max(1,floor), n)) returns
// ErrRange. Invalid mask, wrong cohort, extra landmark cuts or inconsistent
// proof bytes return ErrProof. There is no implicit switch to another mode.
func (p Partition) VerifyArchive(h uint64, old Hash, n uint64, target Hash, floor uint64, bitmap [64]byte, compact bool) error {
	want, err := UseCompact(h, n, floor, bitmap)
	if err != nil {
		return err
	}
	if compact != want {
		return ErrProof
	}
	cuts, err := ArchiveCuts(h/512, n, floor, bitmap, compact)
	if err != nil || !slices.Equal(p.Cuts, cuts) {
		return ErrProof
	}
	return p.Verify(h, old, n, target)
}
