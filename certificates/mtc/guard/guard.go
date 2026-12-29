// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package guard provides the independent, durable pre-signature checkpoint
// reservation required by Bigfoot CA's MTC continuity policy. It is separate
// from the C2SP mirror protocol and must have a distinct restoration domain.
package guard

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrConflict = errors.New("mtc guard: conflicting checkpoint")
var ErrCapacity = errors.New("mtc guard: reservation capacity reached")
var ErrCorrupt = errors.New("mtc guard: inconsistent state")

var metaBucket = []byte("meta")
var reservationsBucket = []byte("reservations")
var originKey = []byte("origin")
var latestKey = []byte("latest")
var countKey = []byte("count")

const recordSize = 8 + 32 + 8 + 32 + 1

type Reservation struct {
	ID        [32]byte
	Candidate checkpoint.Candidate
	Confirmed bool
}

// Store owns a single origin. Its file must be protected and restored
// independently of the CA journal and CA cosigner view.
type Store struct {
	db              database.AtomicStore
	origin          string
	maxReservations uint64
	family          *Family
	number          uint16
}

func Open(path, origin string, maxReservations uint64) (*Store, error) {
	if path == "" || maxReservations == 0 ||
		(checkpoint.State{Origin: origin, Root: merkle.EmptyHash()}).Validate() != nil {
		return nil, checkpoint.ErrInvalid
	}
	db, err := openStore(path)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, origin: origin, maxReservations: maxReservations}
	if err := s.write(func(tx database.WriteTransaction) error {
		if present, err := tx.TableExists(logstore.LayoutTable()); err != nil {
			return err
		} else if present {
			return ErrCorrupt
		}
		meta, err := createGuardTable(tx, metaBucket)
		if err != nil {
			return err
		}
		if _, err := createGuardTable(tx, reservationsBucket); err != nil {
			return err
		}
		if err := effect.InitTransaction(tx); err != nil {
			return err
		}
		old, err := guardRecord(tx, meta, originKey)
		if err != nil {
			return err
		}
		if old != nil {
			count, err := guardRecord(tx, meta, countKey)
			if err != nil {
				return err
			}
			if !bytes.Equal(old, []byte(origin)) || len(count) != 8 {
				return ErrCorrupt
			}
			return nil
		}
		if err := tx.Set(meta, originKey, []byte(origin)); err != nil {
			return err
		}
		return tx.Set(meta, countKey, make([]byte, 8))
	}); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func encode(c checkpoint.Candidate, confirmed bool) [recordSize]byte {
	var data [recordSize]byte
	binary.BigEndian.PutUint64(data[:8], c.Size)
	copy(data[8:40], c.Root[:])
	binary.BigEndian.PutUint64(data[40:48], c.PreviousSize)
	copy(data[48:80], c.PreviousRoot[:])
	if confirmed {
		data[80] = 1
	}
	return data
}

func decode(origin string, data []byte) (checkpoint.Candidate, bool, error) {
	if len(data) != recordSize || data[80] > 1 {
		return checkpoint.Candidate{}, false, ErrCorrupt
	}
	c := checkpoint.Candidate{
		State: checkpoint.State{
			Origin: origin,
			Size:   binary.BigEndian.Uint64(data[:8]),
		},
		PreviousSize: binary.BigEndian.Uint64(data[40:48]),
	}
	copy(c.Root[:], data[8:40])
	copy(c.PreviousRoot[:], data[48:80])
	if err := c.Validate(); err != nil {
		return checkpoint.Candidate{}, false, ErrCorrupt
	}
	return c, data[80] == 1, nil
}

// Reserve durably linearizes one candidate before the CA can sign it. An
// uncertain response is resolved by Lookup with the same ID; neither timeout
// nor saturation frees a reserved checkpoint for a different branch.
func (s *Store) Reserve(id [32]byte, candidate checkpoint.Candidate, proof []merkle.Hash) (Reservation, error) {
	return s.reserve(id, candidate, proof, false)
}

func (s *Store) reserve(id [32]byte, candidate checkpoint.Candidate,
	proof []merkle.Hash, fenced bool,
) (Reservation, error) {
	if s == nil || s.db == nil || id == [32]byte{} || candidate.Origin != s.origin ||
		candidate.Validate() != nil || s.family != nil && candidate.Size > s.family.layout.Capacity {
		return Reservation{}, checkpoint.ErrInvalid
	}
	expectedID, err := candidate.ID()
	if err != nil || id != expectedID {
		return Reservation{}, checkpoint.ErrInvalid
	}
	var result Reservation
	err = s.writeReservation(func(tx database.WriteTransaction) error {
		meta := metaBucket
		if err := checkGuardMode(tx, fenced); err != nil {
			return err
		}
		reservations := reservationsBucket
		old, err := guardRecord(tx, reservations, id[:])
		if err != nil {
			return err
		}
		if old != nil {
			stored, confirmed, err := decode(s.origin, old)
			if err != nil {
				return err
			}
			if stored != candidate {
				return ErrConflict
			}
			result = Reservation{ID: id, Candidate: stored, Confirmed: confirmed}
			return nil
		}
		if s.family != nil {
			current, err := s.family.current(tx)
			if err != nil {
				return err
			}
			if current != s.number {
				return ErrConflict
			}
		}
		countData, err := guardRecord(tx, meta, countKey)
		if err != nil {
			return err
		}
		if len(countData) != 8 {
			return ErrCorrupt
		}
		count := binary.BigEndian.Uint64(countData)
		if count >= s.maxReservations {
			return ErrCapacity
		}
		var previous checkpoint.State
		previous.Origin = s.origin
		previous.Root = merkle.EmptyHash()
		latestID, err := guardRecord(tx, meta, latestKey)
		if err != nil {
			return err
		}
		if latestID != nil {
			if len(latestID) != 32 {
				return ErrCorrupt
			}
			latestData, err := guardRecord(tx, reservations, latestID)
			if err != nil {
				return err
			}
			latest, confirmed, err := decode(s.origin, latestData)
			if err != nil {
				return err
			}
			if !confirmed {
				return ErrConflict
			}
			previous = latest.State
		}
		if candidate.PreviousSize != previous.Size || candidate.PreviousRoot != previous.Root {
			return ErrConflict
		}
		if previous.Size == 0 {
			if len(proof) != 0 {
				return ErrConflict
			}
		} else if !merkle.VerifyConsistency(candidate.Size, 0, previous.Size,
			proof, previous.Root, candidate.Root) {
			return ErrConflict
		}
		data := encode(candidate, false)
		if err := tx.Set(reservations, id[:], data[:]); err != nil {
			return err
		}
		if err := tx.Set(meta, latestKey, id[:]); err != nil {
			return err
		}
		var next [8]byte
		binary.BigEndian.PutUint64(next[:], count+1)
		if err := tx.Set(meta, countKey, next[:]); err != nil {
			return err
		}
		result = Reservation{ID: id, Candidate: candidate}
		return nil
	})
	return result, err
}

func (s *Store) Lookup(id [32]byte) (Reservation, bool, error) {
	if s == nil || s.db == nil || id == [32]byte{} {
		return Reservation{}, false, checkpoint.ErrInvalid
	}
	var result Reservation
	var found bool
	err := s.read(func(tx database.ReadTransaction) error {
		data, err := guardRecord(tx, reservationsBucket, id[:])
		if err != nil {
			return err
		}
		if data == nil {
			return nil
		}
		candidate, confirmed, err := decode(s.origin, data)
		if err != nil {
			return err
		}
		result = Reservation{ID: id, Candidate: candidate, Confirmed: confirmed}
		found = true
		return nil
	})
	return result, found, err
}

// Confirm marks the exact latest reservation complete after the required CA
// and mirror results have been durably observed. It never deletes history.
func (s *Store) Confirm(id [32]byte) error {
	return s.confirm(id, false)
}

func (s *Store) confirm(id [32]byte, fenced bool) error {
	if s == nil || s.db == nil || id == [32]byte{} {
		return checkpoint.ErrInvalid
	}
	return s.write(func(tx database.WriteTransaction) error {
		meta := metaBucket
		if err := checkGuardMode(tx, fenced); err != nil {
			return err
		}
		latest, err := guardRecord(tx, meta, latestKey)
		if err != nil {
			return err
		}
		if !bytes.Equal(latest, id[:]) {
			return ErrConflict
		}
		reservations := reservationsBucket
		stored, err := guardRecord(tx, reservations, id[:])
		if err != nil {
			return err
		}
		candidate, confirmed, err := decode(s.origin, stored)
		if err != nil {
			return err
		}
		if confirmed {
			return nil
		}
		data := encode(candidate, true)
		return tx.Set(reservations, id[:], data[:])
	})
}

func (s *Store) Latest() (Reservation, bool, error) {
	if s == nil || s.db == nil {
		return Reservation{}, false, checkpoint.ErrInvalid
	}
	var id [32]byte
	var found bool
	err := s.read(func(tx database.ReadTransaction) error {
		latest, err := guardRecord(tx, metaBucket, latestKey)
		if err != nil {
			return err
		}
		if latest == nil {
			return nil
		}
		if len(latest) != 32 {
			return ErrCorrupt
		}
		copy(id[:], latest)
		found = true
		return nil
	})
	if err != nil || !found {
		return Reservation{}, found, err
	}
	return s.Lookup(id)
}
