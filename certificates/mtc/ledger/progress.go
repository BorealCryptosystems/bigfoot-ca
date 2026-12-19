// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"

	"go.etcd.io/bbolt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const stateBytes = 8 + 32
const preparedBytes = 32 + 8 + 32 + 8 + 32

func requireCheckpointMode(tx *bbolt.Tx, fenced bool) error {
	if tx == nil {
		return ErrCorrupt
	}
	meta := tx.Bucket(metaBucket)
	if meta == nil {
		return ErrCorrupt
	}
	marker := meta.Get(fencedCheckpointKey)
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

func decodePublished(meta *bbolt.Bucket) (checkpoint.State, error) {
	if meta == nil {
		return checkpoint.State{}, ErrCorrupt
	}
	return decodePublishedState(string(meta.Get(originKey)),
		meta.Get(publishedKey))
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
		return Prepared{}, ErrCorrupt
	}
	return prepared, nil
}

func (j *Journal) Published() (checkpoint.State, error) {
	if j == nil || j.db == nil {
		return checkpoint.State{}, ErrCorrupt
	}
	var state checkpoint.State
	err := j.db.View(func(tx *bbolt.Tx) error {
		var err error
		state, err = decodePublished(tx.Bucket(metaBucket))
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
	err := j.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil {
			return ErrCorrupt
		}
		data := meta.Get(pendingKey)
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
	err := j.db.Update(func(tx *bbolt.Tx) error {
		if err := requireCheckpointMode(tx, false); err != nil {
			return err
		}
		meta := tx.Bucket(metaBucket)
		if pending := meta.Get(pendingKey); pending != nil {
			var err error
			prepared, err = decodePrepared(j.origin, pending)
			found = err == nil
			return err
		}
		published, err := decodePublished(meta)
		if err != nil {
			return err
		}
		state, err := readState(meta)
		if err != nil {
			return err
		}
		if published.Size > state.Size {
			return ErrCorrupt
		}
		priorRoot, err := hashRange(boltNodeReader(tx.Bucket(nodesBucket)), 0, published.Size)
		if err != nil || priorRoot != published.Root {
			return ErrCorrupt
		}
		if state.Size == published.Size {
			return nil
		}
		end := published.Size + maxBatch
		if end < published.Size || end > state.Size {
			end = state.Size
		}
		root, err := hashRange(boltNodeReader(tx.Bucket(nodesBucket)), 0, end)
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
		if err := meta.Put(pendingKey, encodePrepared(prepared)); err != nil {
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
	err := j.db.View(func(tx *bbolt.Tx) error {
		state, err := readState(tx.Bucket(metaBucket))
		if err != nil || end > state.Size {
			return merkle.ErrRange
		}
		entries := tx.Bucket(entriesBucket)
		for index := start; index < end; index++ {
			key := indexKey(index)
			value := entries.Get(key[:])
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
	err := j.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		entries := tx.Bucket(entriesBucket)
		if meta == nil || entries == nil {
			return ErrCorrupt
		}
		state, err := readState(meta)
		if err != nil || end > state.Size {
			return ErrCorrupt
		}
		for index := start; index < end; index++ {
			key := indexKey(index)
			value := entries.Get(key[:])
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
	return j.db.Update(func(tx *bbolt.Tx) error {
		if err := requireCheckpointMode(tx, fenced); err != nil {
			return err
		}
		meta := tx.Bucket(metaBucket)
		nodes := tx.Bucket(nodesBucket)
		intervals := tx.Bucket(publishedIntervalsBucket)
		if meta == nil || nodes == nil || intervals == nil {
			return ErrCorrupt
		}
		pending, err := decodePrepared(j.origin, meta.Get(pendingKey))
		if err != nil || pending != prepared {
			return ErrConflict
		}
		published, err := decodePublished(meta)
		if err != nil || published.Size != prepared.Candidate.PreviousSize ||
			published.Root != prepared.Candidate.PreviousRoot {
			return ErrConflict
		}
		root, err := hashRange(boltNodeReader(nodes), 0, prepared.Candidate.Size)
		if err != nil || root != prepared.Candidate.Root {
			return ErrConflict
		}
		intervalKey := indexKey(prepared.Candidate.Size)
		if intervals.Get(intervalKey[:]) != nil {
			return ErrConflict
		}
		previousKey := indexKey(prepared.Candidate.PreviousSize)
		if err := intervals.Put(intervalKey[:], previousKey[:]); err != nil {
			return err
		}
		var data [stateBytes]byte
		binary.BigEndian.PutUint64(data[:8], prepared.Candidate.Size)
		copy(data[8:], prepared.Candidate.Root[:])
		if err := meta.Put(publishedKey, data[:]); err != nil {
			return err
		}
		return meta.Delete(pendingKey)
	})
}
