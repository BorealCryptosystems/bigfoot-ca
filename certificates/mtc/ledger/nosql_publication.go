// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
	"errors"
)

// IssuancePayload reads the bounded, exact payload paired with an append.
func (j *NoSQLJournal) IssuancePayload(requestID [32]byte) (
	uint64, []byte, error,
) {
	if j == nil {
		return 0, nil, ErrCorrupt
	}
	index, _, payload, found, err := j.LookupIssuance(requestID,
		j.maxEntryBytes, j.maxPayloadBytes)
	if err != nil || !found {
		return 0, nil, errors.Join(err, ErrCorrupt)
	}
	return index, payload, nil
}

// PublicationInterval finds the first confirmed local checkpoint that covers
// index using one bounded index lookup. Its existence alone does not authorize
// public delivery; the separate SQL confirmation must agree.
func (j *NoSQLJournal) PublicationInterval(index uint64) (
	uint64, uint64, error,
) {
	if j == nil || j.db == nil {
		return 0, 0, ErrCorrupt
	}
	published, err := j.Published()
	if err != nil {
		return 0, 0, err
	}
	if index >= published.Size {
		return 0, 0, ErrPublicationPending
	}
	rows, err := j.db.ListPage(noSQLJournalTable,
		noSQLIndexKey('v', index), 1, 8)
	if err != nil || len(rows) != 1 || rows[0] == nil ||
		len(rows[0].Key) != 9 || rows[0].Key[0] != 'v' ||
		len(rows[0].Value) != 8 {
		return 0, 0, errors.Join(err, ErrCorrupt)
	}
	start := binary.BigEndian.Uint64(rows[0].Value)
	end := binary.BigEndian.Uint64(rows[0].Key[1:])
	if start > index || end <= index || end > published.Size {
		return 0, 0, ErrCorrupt
	}
	return start, end, nil
}
