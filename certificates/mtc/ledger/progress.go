// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const stateBytes = 8 + 32
const preparedBytes = 32 + 8 + 32 + 8 + 32

func requireCheckpointMode(tx database.ReadTransaction, fenced bool) error {
	if tx == nil {
		return ErrCorrupt
	}
	meta := metaBucket
	if tableErr := requireJournalTables(tx, meta); tableErr != nil {
		return tableErr
	}
	marker, markerErr := journalRecord(tx, meta, fencedCheckpointKey)
	if markerErr != nil {
		return markerErr
	}
	if fenced {
		if !bytes.Equal(marker, []byte("v2")) {
			return ErrConflict
		}
	} else if marker != nil {
		return ErrConflict
	}
	return nil
}

type Prepared struct {
	ID        [32]byte
	Candidate checkpoint.Candidate
}

func decodePublished(tx database.ReadTransaction) (checkpoint.State, error) {
	meta := metaBucket
	if tableErr := requireJournalTables(tx, meta); tableErr != nil {
		return checkpoint.State{}, tableErr
	}
	originRecord, originRecordErr := journalRecord(tx, meta, originKey)
	if originRecordErr != nil {
		return checkpoint.State{}, originRecordErr
	}
	publishedRecord, publishedRecordErr := journalRecord(tx, meta, publishedKey)
	if publishedRecordErr != nil {
		return checkpoint.State{}, publishedRecordErr
	}
	return decodePublishedState(string(originRecord),
		publishedRecord)
}

func decodePublishedState(origin string, data []byte) (checkpoint.State, error) {
	if len(data) != stateBytes {
		return checkpoint.State{}, ErrCorrupt
	}
	state := checkpoint.State{
		Origin: origin,
		Size:   binary.BigEndian.Uint64(data[:8]),
	}
	copy(state.Root[:], data[8:])
	if state.Validate() != nil {
		return checkpoint.State{}, ErrCorrupt
	}
	return state, nil
}

func encodePrepared(prepared Prepared) []byte {
	var data [preparedBytes]byte
	copy(data[:32], prepared.ID[:])
	binary.BigEndian.PutUint64(data[32:40], prepared.Candidate.Size)
	copy(data[40:72], prepared.Candidate.Root[:])
	binary.BigEndian.PutUint64(data[72:80], prepared.Candidate.PreviousSize)
	copy(data[80:112], prepared.Candidate.PreviousRoot[:])
	return data[:]
}

func decodePrepared(origin string, data []byte) (Prepared, error) {
	if len(data) != preparedBytes {
		return Prepared{}, ErrCorrupt
	}
	prepared := Prepared{
		Candidate: checkpoint.Candidate{
			State: checkpoint.State{
				Origin: origin,
				Size:   binary.BigEndian.Uint64(data[32:40]),
			},
			PreviousSize: binary.BigEndian.Uint64(data[72:80]),
		},
	}
	copy(prepared.ID[:], data[:32])
	copy(prepared.Candidate.Root[:], data[40:72])
	copy(prepared.Candidate.PreviousRoot[:], data[80:112])
	id, err := prepared.Candidate.ID()
	if err != nil || id != prepared.ID {
		return Prepared{}, errors.Join(err, ErrCorrupt)
	}
	return prepared, nil
}

func (j *Journal) Published() (checkpoint.State, error) {
	if j == nil || j.db == nil {
		return checkpoint.State{}, ErrCorrupt
	}
	var state checkpoint.State
	err := j.read(func(tx database.ReadTransaction) error {
		var err error
		state, err = decodePublished(tx)
		return err
	})
	return state, err
}

func (j *Journal) Pending() (Prepared, bool, error) {
	if j == nil || j.db == nil {
		return Prepared{}, false, ErrCorrupt
	}
	var prepared Prepared
	var found bool
	err := j.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		if tableErr := requireJournalTables(tx, meta); tableErr != nil {
			return tableErr
		}
		data, dataErr := journalRecord(tx, meta, pendingKey)
		if dataErr != nil {
			return dataErr
		}
		if data == nil {
			return nil
		}
		var err error
		prepared, err = decodePrepared(j.origin, data)
		found = err == nil
		return err
	})
	return prepared, found, err
}

// Prepare selects at most maxBatch newly appended entries and persists the
// exact candidate before any guard call or signature. A retry reuses that
// candidate even if more entries were appended meanwhile.
func (j *Journal) Prepare(maxBatch uint64) (Prepared, bool, error) {
	if j != nil && j.checkpointFenced.Load() {
		return Prepared{}, false, ErrConflict
	}
	return j.prepare(maxBatch)
}

func (j *Journal) prepare(maxBatch uint64) (Prepared, bool, error) {
	if j == nil || j.db == nil || maxBatch == 0 || maxBatch > j.maxEntries {
		return Prepared{}, false, checkpoint.ErrInvalid
	}
	var prepared Prepared
	var found bool
	err := j.write(func(tx database.WriteTransaction) error {
		if err := requireCheckpointMode(tx, false); err != nil {
			return err
		}
		meta := metaBucket
		pendingRecord, pendingRecordErr := journalRecord(tx, meta, pendingKey)
		if pendingRecordErr != nil {
			return pendingRecordErr
		}
		if pending := pendingRecord; pending != nil {
			var err error
			prepared, err = decodePrepared(j.origin, pending)
			found = err == nil
			return err
		}
		published, err := decodePublished(tx)
		if err != nil {
			return err
		}
		state, err := readState(tx)
		if err != nil {
			return err
		}
		if published.Size > state.Size {
			return ErrCorrupt
		}
		priorRoot, err := hashRange(journalNodeReader(tx), 0, published.Size)
		if err != nil || priorRoot != published.Root {
			return errors.Join(err, ErrCorrupt)
		}
		if state.Size == published.Size {
			return nil
		}
		end := published.Size + maxBatch
		if end < published.Size || end > state.Size {
			end = state.Size
		}
		root, err := hashRange(journalNodeReader(tx), 0, end)
		if err != nil {
			return err
		}
		candidate := checkpoint.Candidate{
			State:        checkpoint.State{Origin: j.origin, Size: end, Root: root},
			PreviousSize: published.Size, PreviousRoot: published.Root,
		}
		id, err := candidate.ID()
		if err != nil {
			return err
		}
		prepared = Prepared{ID: id, Candidate: candidate}
		if err := tx.Set(meta, pendingKey, encodePrepared(prepared)); err != nil {
			return err
		}
		found = true
		return nil
	})
	return prepared, found, err
}

// MirrorRecords reconstructs the exact interval for an independent mirror.
// The mirror ID binds the origin, index and entry hash, not a bearer secret.
func (j *Journal) MirrorRecords(start, end uint64, maxRecords int) ([]Record, error) {
	if j == nil || j.db == nil || maxRecords <= 0 || start > end ||
		end-start > uint64(maxRecords) {
		return nil, checkpoint.ErrInvalid
	}
	records := make([]Record, 0, end-start)
	err := j.read(func(tx database.ReadTransaction) error {
		state, err := readState(tx)
		if err != nil || end > state.Size {
			return errors.Join(err, merkle.ErrRange)
		}
		entries := entriesBucket
		for index := start; index < end; index++ {
			key := indexKey(index)
			value, valueErr := journalRecord(tx, entries, key[:])
			if valueErr != nil {
				return valueErr
			}
			if value == nil {
				return ErrCorrupt
			}
			entry := append([]byte(nil), value...)
			id := MirrorRecordID(j.origin, index, entry)
			records = append(records, Record{RequestID: id, Wire: entry})
		}
		return nil
	})
	return records, err
}

// MirrorRecordsBounded reconstructs a candidate's exact records while
// limiting copied entry bytes. It is used for historical SQL reconciliation
// when the current batch setting may differ from the original one.
func (j *Journal) MirrorRecordsBounded(start, end uint64,
	maxRecords int, maxBytes int64,
) ([]Record, error) {
	if j == nil || j.db == nil || maxRecords <= 0 || maxBytes <= 0 ||
		start > end || end-start > uint64(maxRecords) {
		return nil, checkpoint.ErrInvalid
	}
	var records []Record
	var used int64
	err := j.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		entries := entriesBucket
		if tableErr := requireJournalTables(tx, meta, entries); tableErr != nil {
			return tableErr
		}
		state, err := readState(tx)
		if err != nil || end > state.Size {
			return errors.Join(err, ErrCorrupt)
		}
		for index := start; index < end; index++ {
			key := indexKey(index)
			_, valueSize, sizeErr := journalPrefix(tx, entries, key[:], 0)
			if sizeErr != nil {
				return sizeErr
			}
			if valueSize == 0 || valueSize > maxBytes-used {
				return ErrLimit
			}
			value, valueErr := journalRecord(tx, entries, key[:])
			if valueErr != nil {
				return valueErr
			}
			if len(value) == 0 || int64(len(value)) > maxBytes-used {
				return ErrLimit
			}
			used += int64(len(value))
			entry := bytes.Clone(value)
			records = append(records, Record{
				RequestID: MirrorRecordID(j.origin, index, entry),
				Wire:      entry,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return records, nil
}

// MirrorRecordID is a public-data idempotency key for one mirrored entry.
func MirrorRecordID(origin string, index uint64, entry []byte) [32]byte {
	var position [8]byte
	binary.BigEndian.PutUint64(position[:], index)
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-mirror-entry/v1\x00"))
	_, _ = h.Write([]byte(origin))
	_, _ = h.Write(position[:])
	leaf := merkle.LeafHash(entry)
	_, _ = h.Write(leaf[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return id
}

// Publish moves the exact fully cosigned candidate to the published head.
// It refuses an unconfirmed guard reservation or invalid signatures.
func (j *Journal) Publish(prepared Prepared, reservation guard.Reservation,
	caSignature, mirrorSignature cosign.Signature,
	caPublic, mirrorPublic *mldsa.PublicKey,
) error {
	if j != nil && j.checkpointFenced.Load() {
		return ErrConflict
	}
	return j.publish(false, prepared, reservation, caSignature,
		mirrorSignature, caPublic, mirrorPublic)
}

func (j *Journal) publish(fenced bool, prepared Prepared, reservation guard.Reservation,
	caSignature, mirrorSignature cosign.Signature,
	caPublic, mirrorPublic *mldsa.PublicKey,
) error {
	if j == nil || j.db == nil || caPublic == nil || mirrorPublic == nil ||
		bytes.Equal(caPublic.Bytes(), mirrorPublic.Bytes()) ||
		!reservation.Confirmed ||
		reservation.ID != prepared.ID || reservation.Candidate != prepared.Candidate ||
		cosign.Verify(caPublic, caSignature, j.origin, 0,
			prepared.Candidate.Size, prepared.Candidate.Root) != nil ||
		cosign.Verify(mirrorPublic, mirrorSignature, j.origin, 0,
			prepared.Candidate.Size, prepared.Candidate.Root) != nil ||
		caSignature.Name == mirrorSignature.Name {
		return ErrConflict
	}
	receipt, err := encodePublishedCheckpoint(prepared, caSignature, mirrorSignature, caPublic, mirrorPublic)
	if err != nil {
		return err
	}
	return j.write(func(tx database.WriteTransaction) error {
		if err := requireCheckpointMode(tx, fenced); err != nil {
			return err
		}
		meta := metaBucket
		nodes := nodesBucket
		intervals := publishedIntervalsBucket
		if tableErr := requireJournalTables(tx, meta, nodes, intervals); tableErr != nil {
			return tableErr
		}
		pendingRecord, pendingRecordErr := journalRecord(tx, meta, pendingKey)
		if pendingRecordErr != nil {
			return pendingRecordErr
		}
		pending, err := decodePrepared(j.origin, pendingRecord)
		if err != nil || pending != prepared {
			return errors.Join(err, ErrConflict)
		}
		published, err := decodePublished(tx)
		if err != nil || published.Size != prepared.Candidate.PreviousSize ||
			published.Root != prepared.Candidate.PreviousRoot {
			return errors.Join(err, ErrConflict)
		}
		root, err := hashRange(journalNodeReader(tx), 0, prepared.Candidate.Size)
		if err != nil || root != prepared.Candidate.Root {
			return errors.Join(err, ErrConflict)
		}
		intervalKey := indexKey(prepared.Candidate.Size)
		intervalRecord, intervalRecordErr := journalRecord(tx, intervals, intervalKey[:])
		if intervalRecordErr != nil {
			return intervalRecordErr
		}
		if intervalRecord != nil {
			return ErrConflict
		}
		previousKey := indexKey(prepared.Candidate.PreviousSize)
		if err := tx.Set(intervals, intervalKey[:], previousKey[:]); err != nil {
			return err
		}
		var data [stateBytes]byte
		binary.BigEndian.PutUint64(data[:8], prepared.Candidate.Size)
		copy(data[8:], prepared.Candidate.Root[:])
		if err := tx.Set(meta, publishedKey, data[:]); err != nil {
			return err
		}
		if err := tx.Set(meta, publishedCheckpointKey, receipt); err != nil {
			return err
		}
		return tx.Del(meta, pendingKey)
	})
}
