// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func (j *NoSQLJournal) readLandmark(number uint64) (Landmark, error) {
	wire, found, err := j.readValue(noSQLIndexKey('l', number),
		landmarkRecordBytes)
	if err != nil || !found {
		return Landmark{}, errors.Join(err, ErrCorrupt)
	}
	return decodeLandmark(number, wire)
}

func (j *NoSQLJournal) latestLandmark() (Landmark, error) {
	wire, found, err := j.readValue(noSQLLandmarkLatestKey, 8)
	if err != nil || !found || len(wire) != 8 {
		return Landmark{}, errors.Join(err, ErrCorrupt)
	}
	number := binary.BigEndian.Uint64(wire)
	if number > merkle.MaxTreeSize {
		return Landmark{}, ErrCorrupt
	}
	return j.readLandmark(number)
}

// FirstLandmarkAfter returns the earliest landmark covering index using a
// bounded lookup in the monotonic size index.
func (j *NoSQLJournal) FirstLandmarkAfter(index uint64) (
	Landmark, error,
) {
	if j == nil || j.db == nil || index >= merkle.MaxTreeSize {
		return Landmark{}, ErrCorrupt
	}
	rows, err := j.db.ListPage(noSQLJournalTable,
		noSQLIndexKey('x', index), 1, 8)
	if err != nil {
		return Landmark{}, err
	}
	if len(rows) == 0 {
		return Landmark{}, ErrLandmarkPending
	}
	if rows[0] == nil || len(rows[0].Key) == 0 {
		return Landmark{}, ErrCorrupt
	}
	if rows[0].Key[0] != 'x' {
		return Landmark{}, ErrLandmarkPending
	}
	row := rows[0]
	if len(row.Key) != 9 || len(row.Value) != 8 {
		return Landmark{}, ErrCorrupt
	}
	number := binary.BigEndian.Uint64(row.Value)
	landmark, err := j.readLandmark(number)
	if err != nil || landmark.Size != binary.BigEndian.Uint64(row.Key[1:]) ||
		landmark.Size <= index {
		return Landmark{}, errors.Join(err, ErrCorrupt)
	}
	return landmark, nil
}

// LandmarkPair loads one landmark and its immediate predecessor.
func (j *NoSQLJournal) LandmarkPair(number uint64) (
	Landmark, Landmark, error,
) {
	if j == nil || j.db == nil || number == 0 ||
		number > merkle.MaxTreeSize {
		return Landmark{}, Landmark{}, ErrCorrupt
	}
	previous, err := j.readLandmark(number - 1)
	if err != nil {
		return Landmark{}, Landmark{}, err
	}
	current, err := j.readLandmark(number)
	if err != nil || previous.Size >= current.Size ||
		previous.Expires > current.Expires {
		return Landmark{}, Landmark{}, errors.Join(err, ErrCorrupt)
	}
	return previous, current, nil
}

// ActiveLandmarks returns newest first and one expired predecessor. Every
// lookup is bounded and a long active sequence is rejected, not truncated.
func (j *NoSQLJournal) ActiveLandmarks(now time.Time,
	maxActive int,
) (uint64, []Landmark, error) {
	if j == nil || j.db == nil || now.IsZero() || maxActive <= 0 {
		return 0, nil, ErrCorrupt
	}
	latest, err := j.latestLandmark()
	if err != nil {
		return 0, nil, err
	}
	items := make([]Landmark, 0, min(maxActive, 128))
	priorSize := uint64(merkle.MaxTreeSize + 1)
	priorExpiry := int64(^uint64(0) >> 1)
	for number := latest.Number; ; number-- {
		item, err := j.readLandmark(number)
		if err != nil || item.Size >= priorSize ||
			item.Expires > priorExpiry {
			return 0, nil, errors.Join(err, ErrCorrupt)
		}
		items = append(items, item)
		if !item.ActiveAt(now) {
			return latest.Number, items, nil
		}
		if len(items) > maxActive || number == 0 {
			return 0, nil, ErrLimit
		}
		priorSize, priorExpiry = item.Size, item.Expires
	}
}
