// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"encoding/binary"

	"github.com/smallstep/nosql/database"
)

// Tile returns a C2SP tlog-tiles resource for an authenticated checkpoint.
// Historical partial widths remain available while their checkpoint is kept.
func (r *Replica) Tile(level uint8, index uint64, width uint16) ([]byte, error) {
	if r == nil || r.log == nil || r.state == nil || level > 5 ||
		width == 0 || width > 256 {
		return nil, ErrReplica
	}
	span := uint64(1) << (8 * level)
	if index > (^uint64(0)/256)/span {
		return nil, ErrReplica
	}
	base := index * 256 * span
	end := base + uint64(width)*span
	if end < base || !r.widthServable(level, index, width, end) {
		return nil, ErrReplica
	}
	data := make([]byte, 0, int(width)*32)
	for offset := uint16(0); offset < width; offset++ {
		start := base + uint64(offset)*span
		hash, err := r.log.RangeHash(start, start+span)
		if err != nil {
			return nil, err
		}
		data = append(data, hash[:]...)
	}
	return data, nil
}

// EntryBundle returns one C2SP bundle with length-prefixed exact log entries.
func (r *Replica) EntryBundle(index uint64, width uint16) ([]byte, error) {
	return r.EntryBundleLimited(index, width, 256*65537)
}

// EntryBundleLimited enforces a caller's response budget before copying each
// entry into the bundle. Every single entry is bounded by the MTC wire format.
func (r *Replica) EntryBundleLimited(index uint64, width uint16,
	maxBytes int,
) ([]byte, error) {
	if r == nil || r.log == nil || r.state == nil || width == 0 || width > 256 ||
		index > ^uint64(0)/256 || maxBytes <= 0 {
		return nil, ErrReplica
	}
	base := index * 256
	end := base + uint64(width)
	if end < base || !r.widthServable(0, index, width, end) {
		return nil, ErrReplica
	}
	capacity := int(width) * 128
	if capacity > maxBytes {
		capacity = maxBytes
	}
	data := make([]byte, 0, capacity)
	for entryIndex := base; entryIndex < end; entryIndex++ {
		entry, err := r.log.Entry(entryIndex)
		if err != nil || len(entry) == 0 || len(entry) > 65535 {
			return nil, ErrReplica
		}
		if len(entry)+2 > maxBytes-len(data) {
			return nil, ErrReplica
		}
		data = binary.BigEndian.AppendUint16(data, uint16(len(entry)))
		data = append(data, entry...)
	}
	return data, nil
}

func (r *Replica) widthServable(level uint8, index uint64, width uint16,
	end uint64,
) bool {
	state, err := r.State()
	if err != nil || end > state.Size {
		return false
	}
	if width == 256 {
		return true
	}
	span := uint64(1) << (8 * level)
	wanted := index*256 + uint64(width)
	var found bool
	err = r.read(func(tx database.ReadTransaction) error {
		lower := sizeKey(wanted * span)
		return tx.Scan(checkpointsBucket, database.ScanOptions{Start: lower[:], Limit: 1},
			func(key, _ []byte) (bool, error) {
				found = len(key) == 8 && binary.BigEndian.Uint64(key)/span == wanted
				return false, nil
			})
	})
	return err == nil && found
}
