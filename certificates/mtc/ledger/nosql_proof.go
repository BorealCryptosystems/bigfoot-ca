// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func (j *NoSQLJournal) nodeReader() nodeReader {
	return func(level uint8, index uint64) (merkle.Hash, error) {
		key := nodeKey(level, index)
		value, found, err := j.readValue(noSQLKey('n', key[:]), 32)
		if err != nil || !found || len(value) != 32 {
			return merkle.Hash{}, errors.Join(err, ErrCorrupt)
		}
		var hash merkle.Hash
		copy(hash[:], value)
		return hash, nil
	}
}

// Entry reads an immutable log entry, bounded before transfer from SQL.
func (j *NoSQLJournal) Entry(index uint64) ([]byte, error) {
	state, err := j.State()
	if err != nil || index >= state.Size {
		return nil, ErrCorrupt
	}
	entry, found, err := j.readValue(noSQLIndexKey('e', index),
		j.maxEntryBytes)
	if err != nil || !found || len(entry) == 0 {
		return nil, ErrCorrupt
	}
	if _, err := merkle.ParseLogEntry(entry); err != nil {
		return nil, ErrCorrupt
	}
	leaf, err := j.nodeReader()(0, index)
	if err != nil || leaf != merkle.LeafHash(entry) {
		return nil, ErrCorrupt
	}
	return entry, nil
}

// RootAt computes an unauthenticated historical root from immutable nodes.
func (j *NoSQLJournal) RootAt(size uint64) (merkle.Hash, error) {
	state, err := j.State()
	if err != nil {
		return merkle.Hash{}, err
	}
	if size > state.Size {
		return merkle.Hash{}, merkle.ErrRange
	}
	root, err := hashRange(j.nodeReader(), 0, size)
	if err != nil || size == state.Size && root != state.Root {
		return merkle.Hash{}, errors.Join(err, ErrCorrupt)
	}
	return root, nil
}

func (j *NoSQLJournal) RangeHash(start, end uint64) (merkle.Hash, error) {
	state, err := j.State()
	if err != nil {
		return merkle.Hash{}, err
	}
	if start >= end || end > state.Size {
		return merkle.Hash{}, merkle.ErrRange
	}
	return hashRange(j.nodeReader(), start, end)
}

func (j *NoSQLJournal) ConsistencyProof(oldSize,
	newSize uint64,
) ([]merkle.Hash, error) {
	return j.SubtreeConsistencyProof(0, oldSize, newSize)
}

func (j *NoSQLJournal) SubtreeConsistencyProof(start, end,
	size uint64,
) ([]merkle.Hash, error) {
	state, err := j.State()
	if err != nil {
		return nil, err
	}
	if !merkle.ValidSubtree(start, end) || end > size ||
		size > state.Size {
		return nil, merkle.ErrRange
	}
	if start == end || start == 0 && end == size {
		return nil, nil
	}
	return consistencyPath(j.nodeReader(), 0, size, start, end, true)
}

func (j *NoSQLJournal) InclusionProof(start, end,
	index uint64,
) ([]merkle.Hash, error) {
	if !merkle.ValidSubtree(start, end) || start == end ||
		index < start || index >= end {
		return nil, merkle.ErrRange
	}
	state, err := j.State()
	if err != nil {
		return nil, err
	}
	if end > state.Size {
		return nil, merkle.ErrRange
	}
	return inclusionPath(j.nodeReader(), start, end, index)
}
