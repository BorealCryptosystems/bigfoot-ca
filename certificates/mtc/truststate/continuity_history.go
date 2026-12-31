// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"encoding/binary"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// The first authenticated pair stays first until independent resolution.
// A new pair must add a distinct (size, root), never evict a previous view.
// Individual comparisons and the storage budget are bounded by the record.
type conflictView struct {
	size uint64
	root merkle.Hash
}

func (h generationHead) pairs() []HeadConflict {
	if h.Conflict.Size == 0 {
		return nil
	}
	return append([]HeadConflict{h.Conflict}, h.Additional...)
}

func (h generationHead) validConflict() bool {
	if !h.Conflict.valid() {
		return false
	}
	if h.Conflict.Size == 0 {
		return len(h.Additional) == 0 && !h.Incomplete && h.PMax == (GenerationHead{})
	}
	if h.PMax != (GenerationHead{}) && (h.Size == 0 || h.PMax.Log != h.Log || h.PMax.Size <= h.Size || h.PMax.Size >= h.Conflict.Size) {
		return false
	}
	if len(h.Additional) == 0 {
		return true
	}
	seen := make(map[conflictView]bool)
	for _, c := range h.pairs() {
		if !c.valid() || c.Size == 0 {
			return false
		}
		a, b := conflictView{c.Size, c.First}, conflictView{c.Size, c.Second}
		if seen[a] && seen[b] {
			return false
		}
		seen[a], seen[b] = true, true
	}
	return true
}

func (h generationHead) same(other generationHead) bool {
	return h.Log == other.Log && h.Size == other.Size && h.Root == other.Root &&
		h.Conflict == other.Conflict && h.PMax == other.PMax && h.Incomplete == other.Incomplete &&
		slices.Equal(h.Additional, other.Additional)
}

// A fresh policy may authorize resolution only on the local preparation
// path. A same-policy update can only strengthen the frozen record.
func (h generationHead) preservedBy(next generationHead, resolution bool) bool {
	if next.Log != h.Log || next.Size < h.Size || next.Size == h.Size && next.Root != h.Root {
		return false
	}
	if h.Conflict.Size == 0 {
		return true
	}
	if next.Conflict.Size == 0 {
		return resolution && !h.Incomplete && next.Size == h.Size && h.PMax == (GenerationHead{})
	}
	return h.Size == next.Size && h.Conflict == next.Conflict &&
		(h.PMax == next.PMax || next.PMax.Size > h.PMax.Size) && (!h.Incomplete || next.Incomplete) &&
		len(next.Additional) >= len(h.Additional) && slices.Equal(h.Additional, next.Additional[:len(h.Additional)])
}

func (h *generationHead) observe(c HeadConflict) bool {
	if h.Conflict.Size == 0 {
		h.Conflict = c
		return true
	}
	if h.Incomplete {
		return false
	}
	var first, second bool
	for _, v := range h.pairs() {
		if v.Size != c.Size {
			continue
		}
		first = first || v.First == c.First || v.Second == c.First
		second = second || v.First == c.Second || v.Second == c.Second
	}
	if first && second {
		return false
	}
	h.Additional = append(slices.Clone(h.Additional), c)
	return true
}

// V3 encodes additional views and the incomplete flag. V4 includes an
// exact size and root after each first tuple bearing the prefix flag.
// Old experimental V3 flags without a root are never treated as no debt.
const (
	generationViewsVersion         = 3
	generationPrefixVersion        = 4
	prefixBytes                    = 8 + 32
	incompleteViews         uint64 = 1 << 63
	prefixPresent           uint64 = 1 << 62
)

func appendAlerts(data []byte, h generationHead) []byte {
	for i, c := range h.pairs() {
		size := c.Size
		if i == 0 && h.Incomplete {
			size |= incompleteViews
		}
		if i == 0 && h.PMax.Size != 0 {
			size |= prefixPresent
		}
		data = binary.BigEndian.AppendUint16(data, h.Log)
		data = binary.BigEndian.AppendUint64(data, size)
		data = append(data, c.First[:]...)
		data = append(data, c.Second[:]...)
		if size&prefixPresent != 0 {
			data = binary.BigEndian.AppendUint64(data, h.PMax.Size)
			data = append(data, h.PMax.Root[:]...)
		}
	}
	return data
}

func readAlerts(data []byte, start int, heads []generationHead) error {
	extended, prefixes := false, false
	count := int(binary.BigEndian.Uint16(data[start-2:]))
	at, i := start, 0
	for range count {
		if len(data)-at < conflictBytes {
			return ErrState
		}
		log := binary.BigEndian.Uint16(data[at:])
		for i < len(heads) && heads[i].Log < log {
			i++
		}
		if i == len(heads) || heads[i].Log != log {
			return ErrState
		}
		h := &heads[i]
		size := binary.BigEndian.Uint64(data[at+2:])
		c := HeadConflict{Size: size &^ (incompleteViews | prefixPresent)}
		if c.Size == 0 {
			return ErrState
		}
		copy(c.First[:], data[at+10:at+42])
		copy(c.Second[:], data[at+42:at+74])
		at += conflictBytes
		if h.Conflict.Size != 0 {
			if size != c.Size {
				return ErrState
			}
			extended = true
			h.Additional = append(h.Additional, c)
			continue
		}
		h.Conflict = c
		h.Incomplete = size&incompleteViews != 0
		extended = extended || h.Incomplete
		if size&prefixPresent != 0 {
			if data[0] != generationPrefixVersion || len(data)-at < prefixBytes {
				return ErrState
			}
			prefixes = true
			h.PMax = GenerationHead{Log: log, Size: binary.BigEndian.Uint64(data[at:])}
			copy(h.PMax.Root[:], data[at+8:at+prefixBytes])
			at += prefixBytes
		}
	}
	if at != len(data) || prefixes != (data[0] == generationPrefixVersion) || !prefixes && extended != (data[0] == generationViewsVersion) {
		return ErrState
	}
	return nil
}
