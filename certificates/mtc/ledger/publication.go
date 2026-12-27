// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
	"errors"
	"math"

	"github.com/smallstep/nosql/database"
)

// ErrPublicationPending means the requested entry has not reached a
// published checkpoint. A malformed or unreadable published interval is an
// error, not normal publication lag.
var ErrPublicationPending = errors.New("mtc ledger: checkpoint interval not published")

// IssuancePayload returns the exact public payload committed atomically with
// the entry for this request. An ordinary mirrored entry has no payload.
func (j *Journal) IssuancePayload(requestID [32]byte) (uint64, []byte, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} {
		return 0, nil, ErrCorrupt
	}
	var index uint64
	var payload []byte
	err := j.readLimit(math.MaxInt, func(tx database.ReadTransaction) error {
		intent, intentErr := journalRecord(tx, intentsBucket, requestID[:])
		if intentErr != nil {
			return intentErr
		}
		stored, storedErr := journalRecord(tx, issuancePayloadBucket, requestID[:])
		if storedErr != nil {
			return storedErr
		}
		if len(intent) != 8+32 || len(stored) == 0 {
			return ErrCorrupt
		}
		index = binary.BigEndian.Uint64(intent[:8])
		payload = append([]byte(nil), stored...)
		return nil
	})
	return index, payload, err
}

// PublicationInterval finds the first published checkpoint interval covering
// an entry. Intervals are written atomically with publication, so an entry
// from a prior checkpoint can still receive its prescribed covering subtree
// after later checkpoints have been published.
func (j *Journal) PublicationInterval(index uint64) (uint64, uint64, error) {
	if j == nil || j.db == nil {
		return 0, 0, ErrCorrupt
	}
	var start, end uint64
	err := j.read(func(tx database.ReadTransaction) error {
		published, err := decodePublished(tx)
		if err != nil {
			return errors.Join(err, ErrCorrupt)
		}
		if index >= published.Size {
			return ErrPublicationPending
		}
		key := indexKey(index + 1)
		foundKey, value, seekErr := journalSeek(tx, publishedIntervalsBucket, key[:], database.ScanAscending)
		if seekErr != nil {
			return seekErr
		}
		if len(foundKey) != 8 || len(value) != 8 {
			return ErrCorrupt
		}
		start = binary.BigEndian.Uint64(value)
		end = binary.BigEndian.Uint64(foundKey)
		if start > index || end <= index || end > published.Size {
			return ErrCorrupt
		}
		return nil
	})
	return start, end, err
}
