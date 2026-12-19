// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// Published returns only the durable checkpoint head. It is not by itself a
// public distribution authorization; the SQL checkpoint must also be confirmed.
func (j *NoSQLJournal) Published() (checkpoint.State, error) {
	data, found, err := j.readValue(noSQLPublishedKey, stateBytes)
	if err != nil || !found {
		return checkpoint.State{}, errors.Join(err, ErrCorrupt)
	}
	published, err := decodePublishedState(j.origin, data)
	if err != nil {
		return checkpoint.State{}, err
	}
	state, err := j.State()
	if err != nil || published.Size > state.Size {
		return checkpoint.State{}, ErrCorrupt
	}
	root, err := j.RootAt(published.Size)
	if err != nil || root != published.Root {
		return checkpoint.State{}, ErrCorrupt
	}
	return published, nil
}

// Pending returns one exact checkpoint candidate committed before its remote
// effects. An invalid or incomplete candidate closes the worker.
func (j *NoSQLJournal) Pending() (Prepared, bool, error) {
	data, found, err := j.readValue(noSQLPendingKey, preparedBytes)
	if err != nil || !found {
		return Prepared{}, false, err
	}
	prepared, err := decodePrepared(j.origin, data)
	if err != nil {
		return Prepared{}, false, err
	}
	published, err := j.Published()
	if err != nil || published.Size != prepared.Candidate.PreviousSize ||
		published.Root != prepared.Candidate.PreviousRoot {
		return Prepared{}, false, ErrCorrupt
	}
	root, err := j.RootAt(prepared.Candidate.Size)
	if err != nil || root != prepared.Candidate.Root {
		return Prepared{}, false, ErrCorrupt
	}
	return prepared, true, nil
}

// MirrorRecordsBounded reconstructs one interval without an unbounded scan
// or allocation. Every entry is checked against its immutable leaf node.
func (j *NoSQLJournal) MirrorRecordsBounded(start, end uint64,
	maxRecords int, maxBytes int64,
) ([]Record, error) {
	if j == nil || maxRecords <= 0 || maxBytes <= 0 ||
		start > end || end-start > uint64(maxRecords) {
		return nil, checkpoint.ErrInvalid
	}
	state, err := j.State()
	if err != nil {
		return nil, err
	}
	if end > state.Size {
		return nil, merkle.ErrRange
	}
	var used int64
	var records []Record
	for index := start; index < end; index++ {
		entry, err := j.Entry(index)
		if err != nil {
			return nil, err
		}
		if int64(len(entry)) > maxBytes-used {
			return nil, ErrLimit
		}
		used += int64(len(entry))
		records = append(records, Record{
			RequestID: MirrorRecordID(j.origin, index, entry),
			Wire:      entry,
		})
	}
	return records, nil
}

// MirrorRecords belongs to the unfenced local worker. The configured entry
// ceiling bounds the aggregate batch; SQL supplies its separate explicit
// byte budget through MirrorRecordsBounded after an effect claim.
func (j *NoSQLJournal) MirrorRecords(start, end uint64, maxRecords int) (
	[]Record, error,
) {
	if j == nil || j.db == nil || j.fenced {
		return nil, ErrConflict
	}
	if maxRecords <= 0 || j.maxEntryBytes <= 0 ||
		int64(maxRecords) > math.MaxInt64/int64(j.maxEntryBytes) {
		return nil, checkpoint.ErrInvalid
	}
	return j.MirrorRecordsBounded(start, end, maxRecords,
		int64(maxRecords)*int64(j.maxEntryBytes))
}
