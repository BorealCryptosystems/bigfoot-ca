// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"math/bits"

	"go.etcd.io/bbolt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// hashRange reads the stored complete nodes needed for RFC 9162 MTH on an
// arbitrary interval. It never scans the log's entries.
func hashRange(nodes *bbolt.Bucket, start, end uint64) (merkle.Hash, error) {
	if start == end {
		return merkle.EmptyHash(), nil
	}
	length := end - start
	if bits.OnesCount64(length) == 1 && start%length == 0 {
		level := uint8(bits.TrailingZeros64(length))
		key := nodeKey(level, start/length)
		value := nodes.Get(key[:])
		if len(value) != 32 {
			return merkle.Hash{}, ErrCorrupt
		}
		var result merkle.Hash
		copy(result[:], value)
		return result, nil
	}
	split := uint64(1) << (bits.Len64(length-1) - 1)
	left, err := hashRange(nodes, start, start+split)
	if err != nil {
		return merkle.Hash{}, err
	}
	right, err := hashRange(nodes, start+split, end)
	if err != nil {
		return merkle.Hash{}, err
	}
	return merkle.NodeHash(left, right), nil
}

// RootAt computes a historical root from incremental nodes, without
// rehashing all entries. The returned root is not an authenticated checkpoint.
func (j *Journal) RootAt(size uint64) (merkle.Hash, error) {
	if j == nil || j.db == nil {
		return merkle.Hash{}, ErrCorrupt
	}
	var root merkle.Hash
	err := j.db.View(func(tx *bbolt.Tx) error {
		state, err := readState(tx.Bucket(metaBucket))
		if err != nil {
			return err
		}
		if size > state.Size {
			return merkle.ErrRange
		}
		root, err = hashRange(tx.Bucket(nodesBucket), 0, size)
		return err
	})
	return root, err
}

// RangeHash returns the historical Merkle hash for an exact entry interval.
// Stored immutable nodes avoid rebuilding the tree from all entries.
func (j *Journal) RangeHash(start, end uint64) (merkle.Hash, error) {
	if j == nil || j.db == nil || start >= end {
		return merkle.Hash{}, merkle.ErrRange
	}
	var result merkle.Hash
	err := j.db.View(func(tx *bbolt.Tx) error {
		state, err := readState(tx.Bucket(metaBucket))
		if err != nil || end > state.Size {
			return merkle.ErrRange
		}
		result, err = hashRange(tx.Bucket(nodesBucket), start, end)
		return err
	})
	return result, err
}

func consistencyPath(nodes *bbolt.Bucket, base, size, start, end uint64,
	omitRoot bool,
) ([]merkle.Hash, error) {
	if start == 0 && end == size {
		if omitRoot {
			return nil, nil
		}
		root, err := hashRange(nodes, base, base+size)
		if err != nil {
			return nil, err
		}
		return []merkle.Hash{root}, nil
	}
	split := uint64(1) << (bits.Len64(size-1) - 1)
	var path []merkle.Hash
	var sibling merkle.Hash
	var err error
	if end <= split {
		path, err = consistencyPath(nodes, base, split, start, end, omitRoot)
		if err != nil {
			return nil, err
		}
		sibling, err = hashRange(nodes, base+split, base+size)
	} else if start >= split {
		path, err = consistencyPath(nodes, base+split, size-split,
			start-split, end-split, omitRoot)
		if err != nil {
			return nil, err
		}
		sibling, err = hashRange(nodes, base, base+split)
	} else {
		path, err = consistencyPath(nodes, base+split, size-split,
			0, end-split, false)
		if err != nil {
			return nil, err
		}
		sibling, err = hashRange(nodes, base, base+split)
	}
	if err != nil {
		return nil, err
	}
	return append(path, sibling), nil
}

// ConsistencyProof proves that the prefix of oldSize entries belongs to the
// newSize tree. It is computed from stored nodes in logarithmic depth.
func (j *Journal) ConsistencyProof(oldSize, newSize uint64) ([]merkle.Hash, error) {
	return j.SubtreeConsistencyProof(0, oldSize, newSize)
}

// SubtreeConsistencyProof proves that a historical subtree belongs to the
// specified log prefix, using only stored immutable nodes.
func (j *Journal) SubtreeConsistencyProof(start, end, size uint64) ([]merkle.Hash, error) {
	if j == nil || j.db == nil {
		return nil, ErrCorrupt
	}
	var proof []merkle.Hash
	err := j.db.View(func(tx *bbolt.Tx) error {
		state, err := readState(tx.Bucket(metaBucket))
		if err != nil {
			return err
		}
		if !merkle.ValidSubtree(start, end) || end > size || size > state.Size {
			return merkle.ErrRange
		}
		if start == end || start == 0 && end == size {
			return nil
		}
		proof, err = consistencyPath(tx.Bucket(nodesBucket), 0, size,
			start, end, true)
		return err
	})
	return proof, err
}

func inclusionPath(nodes *bbolt.Bucket, start, end, index uint64) ([]merkle.Hash, error) {
	if end-start == 1 {
		return nil, nil
	}
	split := uint64(1) << (bits.Len64(end-start-1) - 1)
	mid := start + split
	if index < mid {
		path, err := inclusionPath(nodes, start, mid, index)
		if err != nil {
			return nil, err
		}
		sibling, err := hashRange(nodes, mid, end)
		if err != nil {
			return nil, err
		}
		return append(path, sibling), nil
	}
	path, err := inclusionPath(nodes, mid, end, index)
	if err != nil {
		return nil, err
	}
	sibling, err := hashRange(nodes, start, mid)
	if err != nil {
		return nil, err
	}
	return append(path, sibling), nil
}

// InclusionProof returns the RFC 9162 proof for one exact entry in a
// historical MTC subtree. It reads only durable nodes; the caller must
// separately authenticate the subtree with the required cosignatures.
func (j *Journal) InclusionProof(start, end, index uint64) ([]merkle.Hash, error) {
	if j == nil || j.db == nil || !merkle.ValidSubtree(start, end) ||
		start == end || index < start || index >= end {
		return nil, merkle.ErrRange
	}
	var proof []merkle.Hash
	err := j.db.View(func(tx *bbolt.Tx) error {
		state, err := readState(tx.Bucket(metaBucket))
		if err != nil || end > state.Size {
			return merkle.ErrRange
		}
		proof, err = inclusionPath(tx.Bucket(nodesBucket), start, end, index)
		return err
	})
	return proof, err
}
