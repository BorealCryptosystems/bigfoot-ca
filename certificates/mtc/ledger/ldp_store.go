// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

type ldpSource interface {
	RootAt(uint64) (merkle.Hash, error)
	Published() (checkpoint.State, error)
	ActiveLandmarks(time.Time, int) (uint64, []Landmark, error)
	Identity() (JournalIdentity, error)
	FencedCheckpointsReady() bool
}

// LDPStore is a view of the journal's own NoSQL handle. It owns neither a
// connection nor a second log. The private source restricts it to the two
// admitted layouts: standalone local journal and scoped authority journal.
type LDPStore struct {
	ldpSource
	db        database.DB
	table     []byte
	origin    string
	domain    uuid.UUID
	fenced    bool
	authority *NoSQLJournal
	local     *Journal
}

// OpenLDPStore performs no initialization, write, or acquisition of ownership.
func OpenLDPStore(source any) (*LDPStore, error) {
	var s LDPStore
	switch j := source.(type) {
	case *Journal:
		if j == nil || j.db == nil || j.checkpointFenced.Load() {
			return nil, ErrCorrupt
		}
		s.db, _ = j.db.(database.DB)
		s.ldpSource, s.local, s.table = j, j, metaBucket
	case *NoSQLJournal:
		if j == nil || j.db == nil {
			return nil, ErrCorrupt
		}
		s.ldpSource, s.authority, s.db, s.fenced, s.table = j, j, j.db, j.fenced, noSQLJournalTable
	default:
		return nil, database.ErrOpNotSupported
	}
	if err := s.checkLDPScope(); err != nil {
		return nil, err
	}
	id, err := s.Identity()
	if err != nil {
		return nil, err
	}
	s.origin, s.domain = id.Origin, id.Domain
	return &s, nil
}

func (s *LDPStore) readValue(key []byte, limit int) ([]byte, bool, error) {
	if s.authority != nil {
		return s.authority.readValue(key, limit)
	}
	var data []byte
	err := s.local.readLimit(limit, func(tx database.ReadTransaction) error {
		var err error
		data, err = journalBoundedRecord(tx, metaBucket, key, limit)
		return err
	})
	return data, data != nil, err
}

func (s *LDPStore) latestLandmark() (Landmark, error) {
	if s.authority != nil {
		return s.authority.latestLandmark()
	}
	var l Landmark
	err := s.local.read(func(tx database.ReadTransaction) error {
		var err error
		l, err = latestLandmark(tx)
		return err
	})
	return l, err
}

// Neither an authority which moved to another domain nor a partially
// allocated landmark may advance visibility in the final transaction.
func (s *LDPStore) compareBoundary(tx *database.Tx, l Landmark) error {
	if s.local == nil {
		key := noSQLIndexKey('l', l.Number)
		wire := encodeLandmark(l)
		tx.Cmp(s.table, noSQLLandmarkLatestKey, key[1:])
		tx.Cmp(s.table, key, wire[:])
		return nil
	}
	if l.Number == 0 || l.Number > merkle.MaxTreeSize {
		return errors.Join(ErrCorrupt, ErrConflict)
	}
	current, next := indexKey(l.Number), indexKey(l.Number+1)
	wire := encodeLandmark(l)
	tx.Cmp(s.table, fencedCheckpointKey, nil)
	tx.Cmp(landmarksBucket, current[:], wire[:])
	tx.Cmp(landmarksBucket, next[:], nil)
	return nil
}
