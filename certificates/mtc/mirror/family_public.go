// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

var familyPublicPrefixKey = []byte("public-prefix-v1")
var familyPublishedThroughKey = []byte("published-through")

const familyPublicHeaderSize = 10 // version, refresh flag, Unix nanoseconds

// PublicPrefix is an already promoted, signed immutable prefix. Returned
// note bytes belong to the caller. PromotedAt records local publication, not
// the time of a new signature. A refreshed pair also carries signature times.
type PublicPrefix struct {
	State      checkpoint.State
	Note       []byte
	PromotedAt time.Time
	Refreshed  bool
	CATime     time.Time
	MirrorTime time.Time
}

// PublicPrefix reads a persisted promotion without initializing, refreshing
// or signing. Absence is reported separately from corruption. Both signatures
// and the root in the independent local log are checked, even after rotation.
func (r *FamilyReader) PublicPrefix() (PublicPrefix, bool, error) {
	if r == nil || r.replica == nil {
		return PublicPrefix{}, false, ErrReplica
	}
	var data []byte
	err := r.replica.read(func(tx database.ReadTransaction) error {
		var err error
		data, err = mirrorRecord(tx, metaBucket, familyPublicPrefixKey)
		return err
	})
	if err != nil || data == nil {
		return PublicPrefix{}, false, err
	}
	prefix, err := r.decodePublicPrefix(data)
	return prefix, err == nil, err
}

func (r *FamilyReader) decodePublicPrefix(data []byte) (PublicPrefix, error) {
	if len(data) <= familyPublicHeaderSize || len(data) > 65535 || data[0] != 1 || data[1] > 1 {
		return PublicPrefix{}, ErrReplica
	}
	nanos := int64(binary.BigEndian.Uint64(data[2:familyPublicHeaderSize]))
	if nanos <= 0 {
		return PublicPrefix{}, ErrReplica
	}
	replica := r.replica
	note := data[familyPublicHeaderSize:]
	state, ca, err := cosign.ParseCheckpointNote(note, replica.origin, replica.caName, replica.caPublic)
	if err != nil || state.Size == 0 {
		return PublicPrefix{}, errors.Join(ErrReplica, err)
	}
	other, mirror, err := cosign.ParseCheckpointNote(note, replica.origin, replica.mirrorName(), replica.mirrorPublic())
	if err != nil || other != state || ca.Timestamp > 1<<63-1 || mirror.Timestamp > 1<<63-1 {
		return PublicPrefix{}, errors.Join(ErrReplica, err)
	}
	if err := replica.VerifyPublicCandidate(checkpoint.Candidate{
		State:        state,
		PreviousRoot: merkle.EmptyHash(),
	}); err != nil {
		return PublicPrefix{}, err
	}
	return PublicPrefix{
		State:      state,
		Note:       bytes.Clone(note),
		PromotedAt: time.Unix(0, nanos),
		Refreshed:  data[1] == 1,
		CATime:     time.Unix(int64(ca.Timestamp), 0),
		MirrorTime: time.Unix(int64(mirror.Timestamp), 0),
	}, nil
}

func encodePublicPrefix(note []byte, refreshed bool, now time.Time) ([]byte, error) {
	if len(note) == 0 || len(note) > 65535-familyPublicHeaderSize || now.UnixNano() <= 0 {
		return nil, ErrReplica
	}
	data := make([]byte, familyPublicHeaderSize, familyPublicHeaderSize+len(note))
	data[0] = 1
	if refreshed {
		data[1] = 1
	}
	binary.BigEndian.PutUint64(data[2:], uint64(now.UnixNano()))
	return append(data, note...), nil
}

// PromotePublic publishes local verified prefixes, without invoking a signer
// or making network requests. The current log is handled first; closed logs
// are completed in order, retaining a durable cursor to avoid rescanning them
// on restart. Failure preserves all earlier promotions. The existing service
// timer is the caller; there is no new process or background task here.
func (f *Family) PromotePublic(ctx context.Context, maxAge time.Duration) error {
	if f == nil || f.fenced || ctx == nil || maxAge <= 0 {
		return ErrReplica
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.publicMu.Lock()
	defer f.publicMu.Unlock()
	current, err := f.current()
	if err != nil {
		return err
	}
	currentErr := f.promotePublicLog(ctx, current, false, maxAge)
	if currentErr != nil {
		currentErr = fmt.Errorf("publish current mirror log %d: %w", current, currentErr)
	}
	through, err := f.publishedThrough(ctx, current)
	if err != nil {
		return errors.Join(currentErr, err)
	}
	for number := uint32(through) + 1; number < uint32(current); number++ {
		if err := ctx.Err(); err != nil {
			return errors.Join(currentErr, err)
		}
		if err := f.promotePublicLog(ctx, uint16(number), true, maxAge); err != nil {
			return errors.Join(currentErr, fmt.Errorf("publish closed mirror log %d: %w", number, err))
		}
		if err := f.recordPublishedThrough(ctx, uint16(number)); err != nil {
			return errors.Join(currentErr, fmt.Errorf("record mirror publication through log %d: %w", number, err))
		}
	}
	return currentErr
}

func (f *Family) publicNote(number uint16, reader *FamilyReader) ([]byte, bool, error) {
	// Only promotion consults the live refresh cache. Anonymous readers use
	// persisted public records and never acquire the mutation/signing locks.
	f.mu.Lock()
	active, activeLog := f.active, f.activeLog
	f.mu.Unlock()
	if active != nil && activeLog == number {
		return active.PublicCheckpointNote()
	}
	note, err := reader.CheckpointNote()
	return note, false, err
}

func (f *Family) promotePublicLog(ctx context.Context, number uint16, closed bool, maxAge time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	reader, err := f.Reader(number)
	if err != nil {
		return err
	}
	previous, found, err := reader.PublicPrefix()
	if err != nil {
		return err
	}
	if closed && found && previous.State.Size == f.layout.Capacity {
		return nil // Retain the original publication time and exact note.
	}
	note, refreshed, err := f.publicNote(number, reader)
	if err != nil {
		return err
	}
	now := time.Now()
	if found && now.Before(previous.PromotedAt) {
		return ErrReplica
	}
	encoded, err := encodePublicPrefix(note, refreshed, now)
	if err != nil {
		return err
	}
	next, err := reader.decodePublicPrefix(encoded)
	if err != nil {
		return err
	}
	state, err := reader.State()
	if err != nil || state != next.State || closed && state.Size != f.layout.Capacity {
		return errors.Join(ErrReplica, err)
	}
	if found && (state.Size < previous.State.Size || state.Size == previous.State.Size && state != previous.State) {
		return ErrReplica
	}
	if refreshed {
		if next.CATime.After(now) || next.MirrorTime.After(now) ||
			now.Sub(next.CATime) > maxAge || now.Sub(next.MirrorTime) > maxAge {
			return ErrReplica
		}
		if found && state == previous.State && previous.Refreshed {
			if next.CATime.Before(previous.CATime) || next.MirrorTime.Before(previous.MirrorTime) {
				return ErrReplica
			}
			if bytes.Equal(previous.Note, note) {
				return nil
			}
		}
	} else if found && state == previous.State && previous.Refreshed {
		// Restart must not silently replace a timed pair with its older receipt.
		return nil
	}
	start := uint64(0)
	if found {
		start = previous.State.Size
	}
	for index := start; index < state.Size; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !reader.replica.HasEntry(index) {
			return ErrReplica
		}
	}
	return f.state.Modify(ctx, mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		return f.scope(f.state, tx, tx, number, mirrorFamilyTables(), func(scoped database.ReadTransaction, write database.WriteTransaction) error {
			current, err := readState(scoped, f.origin(number))
			if err != nil || current != state {
				return errors.Join(ErrReplica, err)
			}
			prior, err := mirrorRecord(scoped, metaBucket, familyPublicPrefixKey)
			if err != nil {
				return err
			}
			var expected []byte
			if found {
				expected, err = encodePublicPrefix(previous.Note, previous.Refreshed, previous.PromotedAt)
				if err != nil {
					return err
				}
			}
			if !bytes.Equal(prior, expected) {
				return ErrReplica
			}
			return write.Set(metaBucket, familyPublicPrefixKey, encoded)
		})
	})
}

func (f *Family) publishedThrough(ctx context.Context, current uint16) (uint16, error) {
	var through uint16
	err := f.state.View(ctx, mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		value, err := tx.Get(mirrorFamilyTable, familyPublishedThroughKey)
		if err != nil || len(value) != 2 {
			return errors.Join(ErrReplica, err)
		}
		through = binary.BigEndian.Uint16(value)
		if through >= current {
			return ErrReplica
		}
		return nil
	})
	return through, err
}

func (f *Family) recordPublishedThrough(ctx context.Context, number uint16) error {
	return f.state.Modify(ctx, mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		value, err := tx.Get(mirrorFamilyTable, familyPublishedThroughKey)
		if err != nil || len(value) != 2 || uint32(binary.BigEndian.Uint16(value))+1 != uint32(number) {
			return errors.Join(ErrReplica, err)
		}
		var next [2]byte
		binary.BigEndian.PutUint16(next[:], number)
		return tx.Set(mirrorFamilyTable, familyPublishedThroughKey, next[:])
	})
}
