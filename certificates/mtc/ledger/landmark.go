// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
	"errors"
	"time"

	"go.etcd.io/bbolt"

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

func latestLandmark(bucket *bbolt.Bucket) (Landmark, error) {
	if bucket == nil {
		return Landmark{}, ErrCorrupt
	}
	key, data := bucket.Cursor().Last()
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
func proposeLandmark(tx *bbolt.Tx, now time.Time, cadence,
	maxLifetime time.Duration, maxScanEntries uint64,
	expiry EntryExpiry,
) (landmarkProposal, error) {
	if tx.Bucket(landmarksBucket) == nil || tx.Bucket(metaBucket) == nil ||
		tx.Bucket(entriesBucket) == nil {
		return landmarkProposal{}, ErrCorrupt
	}
	previous, err := latestLandmark(tx.Bucket(landmarksBucket))
	if err != nil {
		return landmarkProposal{}, err
	}
	published, err := decodePublished(tx.Bucket(metaBucket))
	if err != nil || published.Size > merkle.MaxTreeSize {
		return landmarkProposal{}, ErrCorrupt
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
	entries := tx.Bucket(entriesBucket)
	for index := previous.Size; index < published.Size; index++ {
		key := indexKey(index)
		entry := entries.Get(key[:])
		if len(entry) == 0 {
			return landmarkProposal{}, ErrCorrupt
		}
		end, err := expiry(entry)
		if err != nil || end < 0 {
			return landmarkProposal{}, ErrCorrupt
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

func writeLandmark(tx *bbolt.Tx, proposal landmarkProposal) error {
	landmarks := tx.Bucket(landmarksBucket)
	sizes := tx.Bucket(landmarkSizesBucket)
	if landmarks == nil || sizes == nil {
		return ErrCorrupt
	}
	zeroKey := indexKey(0)
	if landmarks.Get(zeroKey[:]) == nil {
		zero := encodeLandmark(Landmark{})
		if err := landmarks.Put(zeroKey[:], zero[:]); err != nil {
			return err
		}
	}
	key := indexKey(proposal.Next.Number)
	sizeKey := indexKey(proposal.Next.Size)
	if landmarks.Get(key[:]) != nil || sizes.Get(sizeKey[:]) != nil {
		return ErrCorrupt
	}
	encoded := encodeLandmark(proposal.Next)
	if err := landmarks.Put(key[:], encoded[:]); err != nil {
		return err
	}
	return sizes.Put(sizeKey[:], key[:])
}

// AllocateLandmark records one landmark for the published tree. The expiry
// parser runs under the same bbolt write transaction, so concurrent appends or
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
	err := j.db.Update(func(tx *bbolt.Tx) error {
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
	err := j.db.View(func(tx *bbolt.Tx) error {
		sizes := tx.Bucket(landmarkSizesBucket)
		landmarks := tx.Bucket(landmarksBucket)
		if sizes == nil || landmarks == nil {
			return ErrCorrupt
		}
		key := indexKey(index + 1)
		size, number := sizes.Cursor().Seek(key[:])
		if size == nil {
			return ErrLandmarkPending
		}
		if len(size) != 8 || len(number) != 8 {
			return ErrCorrupt
		}
		value := landmarks.Get(number)
		var err error
		result, err = decodeLandmark(binary.BigEndian.Uint64(number), value)
		if err != nil || result.Size != binary.BigEndian.Uint64(size) {
			return ErrCorrupt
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
	err := j.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(landmarksBucket)
		if bucket == nil {
			return ErrCorrupt
		}
		priorKey := indexKey(number - 1)
		currentKey := indexKey(number)
		var err error
		previous, err = decodeLandmark(number-1, bucket.Get(priorKey[:]))
		if err != nil {
			return err
		}
		current, err = decodeLandmark(number, bucket.Get(currentKey[:]))
		if err != nil || previous.Size >= current.Size ||
			previous.Expires > current.Expires {
			return ErrCorrupt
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
	err := j.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(landmarksBucket)
		if bucket == nil {
			return ErrCorrupt
		}
		cursor := bucket.Cursor()
		key, value := cursor.Last()
		if key == nil {
			return ErrLandmarkPending
		}
		if len(key) != 8 {
			return ErrCorrupt
		}
		latest = binary.BigEndian.Uint64(key)
		priorSize := uint64(merkle.MaxTreeSize + 1)
		priorExpiry := int64(^uint64(0) >> 1)
		for {
			if len(key) != 8 {
				return ErrCorrupt
			}
			item, err := decodeLandmark(binary.BigEndian.Uint64(key), value)
			if err != nil || item.Size >= priorSize || item.Expires > priorExpiry {
				return ErrCorrupt
			}
			result = append(result, item)
			if !item.ActiveAt(now) {
				return nil
			}
			if len(result) > maxActive {
				return ErrLimit
			}
			priorSize, priorExpiry = item.Size, item.Expires
			key, value = cursor.Prev()
		}
	})
	return latest, result, err
}
