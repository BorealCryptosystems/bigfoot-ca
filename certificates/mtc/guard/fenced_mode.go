// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"encoding/binary"

	"github.com/smallstep/nosql/database"
)

var fencedModeKey = []byte("fenced-protocol-v2")

func checkGuardMode(tx database.ReadTransaction, fenced bool) error {
	mode, err := guardRecord(tx, metaBucket, fencedModeKey)
	if err != nil {
		return err
	}
	if fenced && len(mode) == 1 && mode[0] == 2 || !fenced && mode == nil {
		return nil
	}
	return ErrConflict
}

// EnableFencedProtocol permanently binds this store to the v2 private RPC.
// Conversion of a nonempty v1 history is refused so effect identities cannot
// be mixed across protocols.
func (s *Store) EnableFencedProtocol() error {
	if s == nil || s.db == nil {
		return ErrCorrupt
	}
	if s.family != nil {
		if !s.family.fenced {
			return ErrConflict
		}
		_, err := s.family.FencedProtocol()
		return err
	}
	return s.write(func(tx database.WriteTransaction) error {
		meta := metaBucket
		mode, err := guardRecord(tx, meta, fencedModeKey)
		if err != nil {
			return err
		}
		if mode != nil {
			if len(mode) != 1 || mode[0] != 2 {
				return ErrCorrupt
			}
			return nil
		}
		count, err := guardRecord(tx, meta, countKey)
		if err != nil {
			return err
		}
		if len(count) != 8 || binary.BigEndian.Uint64(count) != 0 {
			return ErrConflict
		}
		latest, err := guardRecord(tx, meta, latestKey)
		if err != nil {
			return err
		}
		if latest != nil {
			return ErrConflict
		}
		return tx.Set(meta, fencedModeKey, []byte{2})
	})
}

func (s *Store) FencedProtocol() (bool, error) {
	if s == nil || s.db == nil {
		return false, ErrCorrupt
	}
	if s.family != nil {
		return s.family.FencedProtocol()
	}
	var fenced bool
	err := s.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		mode, err := guardRecord(tx, meta, fencedModeKey)
		if err != nil {
			return err
		}
		if mode == nil {
			return nil
		}
		if len(mode) != 1 || mode[0] != 2 {
			return ErrCorrupt
		}
		fenced = true
		return nil
	})
	return fenced, err
}
