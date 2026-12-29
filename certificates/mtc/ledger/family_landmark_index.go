// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"time"

	"github.com/smallstep/nosql/database"
)

var noSQLFamilyLandmarks = []byte("mtc_family_landmarks")

// FamilyLandmark identifies one landmark without loading a journal engine.
// It is scheduling metadata; validation of a certificate still needs its exact
// journal proof and the relying party's current trust policy.
type FamilyLandmark struct {
	LogNumber uint16
	Landmark  Landmark
}

func finalLandmarkKey(number uint16) []byte {
	return append([]byte{'p'}, familyLogKey(number)...)
}

func activeLandmarkKey(number uint16, landmark Landmark) []byte {
	key := make([]byte, 19)
	key[0] = 'a'
	binary.BigEndian.PutUint64(key[1:9], uint64(landmark.Expires))
	binary.BigEndian.PutUint16(key[9:11], number)
	binary.BigEndian.PutUint64(key[11:], landmark.Number)
	return key
}

func (f *NoSQLFamily) scanLandmarks(ctx context.Context, options database.RangeOptions, visit func(*database.Entry) error) error {
	if f == nil || ctx == nil {
		return ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	scanner, ok := f.store.(interface {
		ScanRangeContext(context.Context, []byte, database.RangeOptions, func(*database.Entry) error) error
	})
	if !ok {
		return database.ErrOpNotSupported
	}
	return scanner.ScanRangeContext(ctx, noSQLFamilyLandmarks, options, visit)
}

func (f *NoSQLFamily) pendingFinalLandmark(ctx context.Context) (uint16, []byte, error) {
	var number uint16
	var value []byte
	err := f.scanLandmarks(ctx, database.RangeOptions{
		First: []byte{'p'}, Last: []byte{'q'}, Limit: 1, MaxValueBytes: 8,
	}, func(entry *database.Entry) error {
		if entry == nil || !bytes.Equal(entry.Bucket, noSQLFamilyLandmarks) ||
			len(entry.Key) != 3 || entry.Key[0] != 'p' || len(entry.Value) != 8 {
			return ErrCorrupt
		}
		number = binary.BigEndian.Uint16(entry.Key[1:])
		if number == 0 || number >= f.config.Last || binary.BigEndian.Uint64(entry.Value) != f.config.Capacity {
			return ErrCorrupt
		}
		value = bytes.Clone(entry.Value)
		return nil
	})
	return number, value, err
}

func activeLandmarkRange(now time.Time, limit int64) (database.RangeOptions, error) {
	if now.IsZero() || now.Unix() <= 0 || limit <= 0 {
		return database.RangeOptions{}, ErrCorrupt
	}
	first := make([]byte, 9)
	first[0] = 'a'
	// Expires is a positive int64 second. This uint64 addition cannot wrap.
	binary.BigEndian.PutUint64(first[1:], uint64(now.Unix())+1)
	return database.RangeOptions{First: first, Last: []byte{'b'}, Limit: limit, MaxValueBytes: landmarkRecordBytes}, nil
}

func (f *NoSQLFamily) decodeActiveLandmark(entry *database.Entry, now time.Time) (FamilyLandmark, error) {
	if entry == nil || !bytes.Equal(entry.Bucket, noSQLFamilyLandmarks) ||
		len(entry.Key) != 19 || entry.Key[0] != 'a' {
		return FamilyLandmark{}, ErrCorrupt
	}
	number := binary.BigEndian.Uint16(entry.Key[9:11])
	landmark, err := decodeLandmark(binary.BigEndian.Uint64(entry.Key[11:]), entry.Value)
	if err != nil || number == 0 || number > f.config.Last || landmark.Number == 0 ||
		landmark.Size > f.config.Capacity || !landmark.ActiveAt(now) ||
		!bytes.Equal(entry.Key, activeLandmarkKey(number, landmark)) {
		return FamilyLandmark{}, errors.Join(ErrCorrupt, err)
	}
	return FamilyLandmark{LogNumber: number, Landmark: landmark}, nil
}

func (f *NoSQLFamily) requireLandmarkBudget(ctx context.Context, now time.Time, maxActive int) error {
	options, err := activeLandmarkRange(now, int64(maxActive))
	if err != nil {
		return err
	}
	count := 0
	err = f.scanLandmarks(ctx, options, func(entry *database.Entry) error {
		if _, err := f.decodeActiveLandmark(entry, now); err != nil {
			return err
		}
		count++
		return nil
	})
	if err != nil {
		return err
	}
	if count >= maxActive {
		return ErrLimit
	}
	return nil
}

// ActiveLandmarks returns one bounded page ordered by expiry, log and landmark.
// after is an opaque cursor from a previous page. A nonempty page returns its
// last key as the next cursor; an empty page ends that scan. Concurrent updates
// within a page are refused. Pages across separate calls are not a snapshot:
// periodic callers restart from nil after reaching the end. Nothing is deleted
// when an entry expires, and no historical journal engine is retained here.
func (f *NoSQLFamily) ActiveLandmarks(ctx context.Context, now time.Time, after []byte, limit int) ([]FamilyLandmark, []byte, error) {
	if limit <= 0 || limit > database.MaxListPageEntries ||
		len(after) != 0 && (len(after) != 19 || after[0] != 'a') {
		return nil, nil, ErrCorrupt
	}
	catalog, raw, err := f.read(ctx)
	if err != nil {
		return nil, nil, err
	}
	options, err := activeLandmarkRange(now, int64(limit))
	if err != nil {
		return nil, nil, err
	}
	if len(after) != 0 {
		next := append(bytes.Clone(after), 0)
		if bytes.Compare(next, options.First) > 0 {
			options.First = next
		}
	}
	var items []FamilyLandmark
	var cursor []byte
	err = f.scanLandmarks(ctx, options, func(entry *database.Entry) error {
		item, err := f.decodeActiveLandmark(entry, now)
		if err != nil {
			return err
		}
		items = append(items, item)
		cursor = bytes.Clone(entry.Key)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	_, check, err := f.read(ctx)
	if err != nil || !bytes.Equal(raw, check) {
		return nil, nil, errors.Join(ErrConflict, err)
	}
	for _, item := range items {
		if item.LogNumber > catalog.current {
			return nil, nil, ErrCorrupt
		}
	}
	return items, cursor, nil
}
