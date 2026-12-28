// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// Landmark is an immutable entry of the MTC landmark sequence. Number zero
// always describes an empty tree and has an expiration of zero.
type Landmark struct {
	Number      uint64
	Size        uint64
	Expires     int64
	AllocatedAt int64
}

// ActiveAt reports whether the landmark has not reached its expiration instant.
func (landmark Landmark) ActiveAt(now time.Time) bool {
	return !now.IsZero() && time.Unix(landmark.Expires, 0).After(now)
}

// EntryExpiry returns the notAfter Unix second for a certificate log entry.
// The caller supplies the format-specific parser; the journal owns the atomic
// landmark transition and never trusts an unparsed expiry.
type EntryExpiry func(entry []byte) (int64, error)

const landmarkRecordBytes = 24

var ErrLandmarkPending = errors.New("mtc ledger: landmark interval not ready")

func encodeLandmark(value Landmark) [landmarkRecordBytes]byte {
	var out [landmarkRecordBytes]byte
	binary.BigEndian.PutUint64(out[:8], value.Size)
	binary.BigEndian.PutUint64(out[8:16], uint64(value.Expires))
	binary.BigEndian.PutUint64(out[16:24], uint64(value.AllocatedAt))
	return out
}

func decodeLandmark(number uint64, data []byte) (Landmark, error) {
	if len(data) != landmarkRecordBytes {
		return Landmark{}, ErrCorrupt
	}
	value := Landmark{
		Number:      number,
		Size:        binary.BigEndian.Uint64(data[:8]),
		Expires:     int64(binary.BigEndian.Uint64(data[8:16])),
		AllocatedAt: int64(binary.BigEndian.Uint64(data[16:24])),
	}
	if number == 0 {
		if value.Size != 0 || value.Expires != 0 || value.AllocatedAt != 0 {
			return Landmark{}, ErrCorrupt
		}
	} else if value.Size == 0 || value.Size > merkle.MaxTreeSize ||
		number > value.Size ||
		value.Expires <= 0 || value.AllocatedAt <= 0 ||
		value.Expires < value.AllocatedAt {
		return Landmark{}, ErrCorrupt
	}
	return value, nil
}

func latestLandmark(tx database.ReadTransaction) (Landmark, error) {
	bucket := landmarksBucket
	if tableErr := requireJournalTables(tx, bucket); tableErr != nil {
		return Landmark{}, tableErr
	}
	key, data, err := journalSeek(tx, bucket, nil, database.ScanDescending)
	if err != nil {
		return Landmark{}, err
	}
	if key == nil {
		return Landmark{}, nil
	}
	if len(key) != 8 {
		return Landmark{}, ErrCorrupt
	}
	return decodeLandmark(binary.BigEndian.Uint64(key), data)
}

type landmarkProposal struct {
	Previous  Landmark
	Published checkpoint.State
	Next      Landmark
}

// proposeLandmark reads one exact interval without changing the journal.
// maxScanEntries=0 retains the local store's historical unbounded contract;
// fenced callers must supply a positive configured bound.
func proposeLandmark(tx database.ReadTransaction, now time.Time, cadence,
	maxLifetime time.Duration, maxScanEntries uint64,
	expiry EntryExpiry,
) (landmarkProposal, error) {
	if tableErr := requireJournalTables(tx, landmarksBucket, metaBucket, entriesBucket); tableErr != nil {
		return landmarkProposal{}, tableErr
	}
	previous, err := latestLandmark(tx)
	if err != nil {
		return landmarkProposal{}, err
	}
	published, err := decodePublished(tx)
	if err != nil || published.Size > merkle.MaxTreeSize {
		return landmarkProposal{}, errors.Join(err, ErrCorrupt)
	}
	if published.Size <= previous.Size {
		return landmarkProposal{}, ErrLandmarkPending
	}
	if maxScanEntries != 0 && published.Size-previous.Size > maxScanEntries {
		return landmarkProposal{}, ErrLimit
	}
	if previous.Number > 0 &&
		now.Unix()-previous.AllocatedAt < int64(cadence/time.Second) {
		return landmarkProposal{}, ErrLandmarkPending
	}
	if previous.Number >= merkle.MaxTreeSize {
		return landmarkProposal{}, ErrLimit
	}
	maxExpiry := now.Add(maxLifetime).Unix()
	if maxExpiry <= now.Unix() {
		return landmarkProposal{}, ErrCorrupt
	}
	if previous.Expires > maxExpiry {
		maxExpiry = previous.Expires
	}
	entries := entriesBucket
	for index := previous.Size; index < published.Size; index++ {
		key := indexKey(index)
		entry, entryErr := journalRecord(tx, entries, key[:])
		if entryErr != nil {
			return landmarkProposal{}, entryErr
		}
		if len(entry) == 0 {
			return landmarkProposal{}, ErrCorrupt
		}
		end, err := expiry(entry)
		if err != nil || end < 0 {
			return landmarkProposal{}, errors.Join(err, ErrCorrupt)
		}
		if end > maxExpiry {
			maxExpiry = end
		}
	}
	return landmarkProposal{
		Previous:  previous,
		Published: published,
		Next: Landmark{
			Number:      previous.Number + 1,
			Size:        published.Size,
			Expires:     maxExpiry,
			AllocatedAt: now.Unix(),
		},
	}, nil
}

func writeLandmark(tx database.WriteTransaction, proposal landmarkProposal) error {
	landmarks := landmarksBucket
	sizes := landmarkSizesBucket
	if tableErr := requireJournalTables(tx, landmarks, sizes); tableErr != nil {
		return tableErr
	}
	zeroKey := indexKey(0)
	zeroLandmarkRecord, zeroLandmarkRecordErr := journalRecord(tx, landmarks, zeroKey[:])
	if zeroLandmarkRecordErr != nil {
		return zeroLandmarkRecordErr
	}
	if zeroLandmarkRecord == nil {
		zero := encodeLandmark(Landmark{})
		if err := tx.Set(landmarks, zeroKey[:], zero[:]); err != nil {
			return err
		}
	}
	key := indexKey(proposal.Next.Number)
	sizeKey := indexKey(proposal.Next.Size)
	currentLandmarkRecord, currentLandmarkRecordErr := journalRecord(tx, landmarks, key[:])
	if currentLandmarkRecordErr != nil {
		return currentLandmarkRecordErr
	}
	sizeRecord, sizeRecordErr := journalRecord(tx, sizes, sizeKey[:])
	if sizeRecordErr != nil {
		return sizeRecordErr
	}
	if currentLandmarkRecord != nil || sizeRecord != nil {
		return ErrCorrupt
	}
	encoded := encodeLandmark(proposal.Next)
	if err := tx.Set(landmarks, key[:], encoded[:]); err != nil {
		return err
	}
	return tx.Set(sizes, sizeKey[:], key[:])
}

// AllocateLandmark records one landmark for the published tree. The expiry
// parser runs under the same nosql write transaction, so concurrent appends or
// checkpoint publication cannot change the selected interval. A cadence
// interval is a minimum between allocations, not a timer started by this API.
func (j *Journal) AllocateLandmark(now time.Time, cadence, maxLifetime time.Duration,
	expiry EntryExpiry,
) (Landmark, error) {
	if j == nil || j.db == nil || now.IsZero() || now.Unix() <= 0 ||
		cadence < time.Second || maxLifetime < time.Second || expiry == nil ||
		j.checkpointFenced.Load() {
		return Landmark{}, ErrCorrupt
	}
	var result Landmark
	err := j.write(func(tx database.WriteTransaction) error {
		if err := requireCheckpointMode(tx, false); err != nil {
			return err
		}
		proposal, err := proposeLandmark(tx, now, cadence,
			maxLifetime, 0, expiry)
		if err != nil {
			return err
		}
		result = proposal.Next
		return writeLandmark(tx, proposal)
	})
	return result, err
}

// FirstLandmarkAfter returns the earliest landmark covering index. The
// secondary size index makes the lookup logarithmic in the sequence length.
func (j *Journal) FirstLandmarkAfter(index uint64) (Landmark, error) {
	if j == nil || j.db == nil || index >= merkle.MaxTreeSize {
		return Landmark{}, ErrCorrupt
	}
	var result Landmark
	err := j.read(func(tx database.ReadTransaction) error {
		sizes := landmarkSizesBucket
		landmarks := landmarksBucket
		if tableErr := requireJournalTables(tx, sizes, landmarks); tableErr != nil {
			return tableErr
		}
		key := indexKey(index + 1)
		size, number, seekErr := journalSeek(tx, sizes, key[:], database.ScanAscending)
		if seekErr != nil {
			return seekErr
		}
		if size == nil {
			return ErrLandmarkPending
		}
		if len(size) != 8 || len(number) != 8 {
			return ErrCorrupt
		}
		value, valueErr := journalRecord(tx, landmarks, number)
		if valueErr != nil {
			return valueErr
		}
		var err error
		result, err = decodeLandmark(binary.BigEndian.Uint64(number), value)
		if err != nil || result.Size != binary.BigEndian.Uint64(size) {
			return errors.Join(err, ErrCorrupt)
		}
		return nil
	})
	return result, err
}

// LandmarkPair loads one landmark and its predecessor for subtree selection.
func (j *Journal) LandmarkPair(number uint64) (Landmark, Landmark, error) {
	if j == nil || j.db == nil || number == 0 {
		return Landmark{}, Landmark{}, ErrCorrupt
	}
	var previous, current Landmark
	err := j.read(func(tx database.ReadTransaction) error {
		bucket := landmarksBucket
		if tableErr := requireJournalTables(tx, bucket); tableErr != nil {
			return tableErr
		}
		priorKey := indexKey(number - 1)
		currentKey := indexKey(number)
		var err error
		priorLandmarkRecord, priorLandmarkRecordErr := journalRecord(tx, bucket, priorKey[:])
		if priorLandmarkRecordErr != nil {
			return priorLandmarkRecordErr
		}
		previous, err = decodeLandmark(number-1, priorLandmarkRecord)
		if err != nil {
			return err
		}
		currentLandmarkRecord, currentLandmarkRecordErr := journalRecord(tx, bucket, currentKey[:])
		if currentLandmarkRecordErr != nil {
			return currentLandmarkRecordErr
		}
		current, err = decodeLandmark(number, currentLandmarkRecord)
		if err != nil || previous.Size >= current.Size ||
			previous.Expires > current.Expires {
			return errors.Join(err, ErrCorrupt)
		}
		return nil
	})
	return previous, current, err
}

// ActiveLandmarks returns newest first, ending with one expired landmark.
// maxActive is a configured relying-party resource bound. A large active
// sequence is rejected, never silently truncated.
func (j *Journal) ActiveLandmarks(now time.Time, maxActive int) (uint64, []Landmark, error) {
	if j == nil || j.db == nil || now.IsZero() || maxActive <= 0 {
		return 0, nil, ErrCorrupt
	}
	var latest uint64
	var result []Landmark
	err := j.read(func(tx database.ReadTransaction) error {
		bucket := landmarksBucket
		if tableErr := requireJournalTables(tx, bucket); tableErr != nil {
			return tableErr
		}
		priorSize := uint64(merkle.MaxTreeSize + 1)
		priorExpiry := int64(^uint64(0) >> 1)
		ended := false
		scanLimit := maxActive
		if scanLimit < math.MaxInt {
			scanLimit++
		}
		err := tx.Scan(bucket, database.ScanOptions{
			Limit: scanLimit,
			Order: database.ScanDescending,
		}, func(key, value []byte) (bool, error) {
			if len(key) != 8 {
				return false, ErrCorrupt
			}
			if len(result) == 0 {
				latest = binary.BigEndian.Uint64(key)
			}
			item, err := decodeLandmark(binary.BigEndian.Uint64(key), value)
			if err != nil || item.Size >= priorSize || item.Expires > priorExpiry {
				return false, errors.Join(err, ErrCorrupt)
			}
			result = append(result, item)
			if !item.ActiveAt(now) {
				ended = true
				return false, nil
			}
			if len(result) > maxActive {
				return false, ErrLimit
			}
			priorSize, priorExpiry = item.Size, item.Expires
			return true, nil
		})
		if err != nil {
			return err
		}
		if len(result) == 0 {
			return ErrLandmarkPending
		}
		if !ended {
			return ErrCorrupt
		}
		return nil
	})
	return latest, result, err
}
