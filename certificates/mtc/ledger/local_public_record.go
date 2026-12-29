// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

var localPublicRecordKey = []byte("local-public-v1")

const localPublicRecordHeader = 41 // version, checked size, checked prefix root
const MaxLocalPublicNoteBytes = 32 << 10

// LocalPublicRecord persists bounded entry-check progress and the last promoted
// checkpoint note. An empty Note exposes no prefix. CheckedRoot is a storage
// consistency check, not a signature or validation credential. The transport
// authenticates both note signatures and the exact origin before any use.
// Note and the CAS token returned with it are owned by the caller.
type LocalPublicRecord struct {
	CheckedSize uint64
	CheckedRoot merkle.Hash
	Note        []byte
}

func encodeLocalPublicRecord(record LocalPublicRecord) ([]byte, error) {
	if record.CheckedSize > merkle.MaxTreeSize || len(record.Note) > MaxLocalPublicNoteBytes ||
		record.CheckedSize == 0 && (record.CheckedRoot != merkle.EmptyHash() || len(record.Note) != 0) {
		return nil, ErrCorrupt
	}
	wire := make([]byte, localPublicRecordHeader, localPublicRecordHeader+len(record.Note))
	wire[0] = 1
	binary.BigEndian.PutUint64(wire[1:9], record.CheckedSize)
	copy(wire[9:], record.CheckedRoot[:])
	return append(wire, record.Note...), nil
}

func decodeLocalPublicRecord(wire []byte) (LocalPublicRecord, error) {
	if len(wire) < localPublicRecordHeader || len(wire) > localPublicRecordHeader+MaxLocalPublicNoteBytes || wire[0] != 1 {
		return LocalPublicRecord{}, ErrCorrupt
	}
	record := LocalPublicRecord{CheckedSize: binary.BigEndian.Uint64(wire[1:9]),
		Note: bytes.Clone(wire[localPublicRecordHeader:])}
	copy(record.CheckedRoot[:], wire[9:localPublicRecordHeader])
	_, err := encodeLocalPublicRecord(record)
	return record, err
}

func (j *NoSQLJournal) checkLocalPublicRecord(ctx context.Context, record LocalPublicRecord) error {
	if j == nil || j.family == nil || j.fenced || ctx == nil {
		return ErrCorrupt
	}
	if _, err := j.FamilyBinding(ctx, j.family.store); err != nil {
		return err
	}
	published, err := j.Published()
	if err != nil || record.CheckedSize > published.Size {
		return errors.Join(ErrCorrupt, err)
	}
	root, err := j.RootAt(record.CheckedSize)
	if err != nil || root != record.CheckedRoot {
		return errors.Join(ErrCorrupt, err)
	}
	return ctx.Err()
}

// LocalPublicRecord reads the publication and its opaque CAS token. Absence
// returns the empty prefix and a nil token. It neither creates nor promotes a
// journal and rejects shared-store use, which requires its separate proof.
func (j *NoSQLJournal) LocalPublicRecord(ctx context.Context) (LocalPublicRecord, []byte, error) {
	if j == nil || j.family == nil || j.fenced || ctx == nil {
		return LocalPublicRecord{}, nil, ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return LocalPublicRecord{}, nil, err
	}
	wire, found, err := j.readValue(localPublicRecordKey, localPublicRecordHeader+MaxLocalPublicNoteBytes)
	if err != nil {
		return LocalPublicRecord{}, nil, err
	}
	record := LocalPublicRecord{CheckedRoot: merkle.EmptyHash()}
	if found {
		record, err = decodeLocalPublicRecord(wire)
		if err != nil {
			return LocalPublicRecord{}, nil, err
		}
	}
	if err := j.checkLocalPublicRecord(ctx, record); err != nil {
		return LocalPublicRecord{}, nil, err
	}
	return record, bytes.Clone(wire), nil
}

// StoreLocalPublicRecord stores only monotone checked progress. The caller
// validates the note and its publication time before calling. This operation
// never changes the immutable original checkpoint, signs, or repeats a write
// after an uncertain result. A stale token returns ErrConflict.
func (j *NoSQLJournal) StoreLocalPublicRecord(ctx context.Context, previous []byte, next LocalPublicRecord) error {
	wire, err := encodeLocalPublicRecord(next)
	if err != nil {
		return err
	}
	if err := j.checkLocalPublicRecord(ctx, next); err != nil {
		return err
	}
	if previous != nil {
		prior, err := decodeLocalPublicRecord(previous)
		if err != nil || next.CheckedSize < prior.CheckedSize ||
			next.CheckedSize == prior.CheckedSize && next.CheckedRoot != prior.CheckedRoot {
			return errors.Join(ErrConflict, err)
		}
	}
	domain, err := journalDomainRecord(j.origin, j.domain)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(noSQLJournalTable, domainKey, domain)
	tx.Cmp(noSQLJournalTable, localPublicRecordKey, previous)
	tx.Set(noSQLJournalTable, localPublicRecordKey, wire)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := j.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) {
			return errors.Join(ErrConflict, err)
		}
		return errors.Join(ErrUncertain, err)
	}
	return nil
}
