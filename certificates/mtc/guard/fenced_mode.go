// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"encoding/binary"

	"go.etcd.io/bbolt"
)

var fencedModeKey = []byte("fenced-protocol-v2")

func guardModeAllows(meta *bbolt.Bucket, fenced bool) bool {
	if meta == nil {
		return false
	}
	mode := meta.Get(fencedModeKey)
	if fenced {
		return len(mode) == 1 && mode[0] == 2
	}
	return mode == nil
}

// EnableFencedProtocol permanently binds this store to the v2 private RPC.
// Conversion of a nonempty v1 history is refused so effect identities cannot
// be mixed across protocols.
func (s *Store) EnableFencedProtocol() error {
	if s == nil || s.db == nil {
		return ErrCorrupt
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil {
			return ErrCorrupt
		}
		if mode := meta.Get(fencedModeKey); mode != nil {
			if len(mode) != 1 || mode[0] != 2 {
				return ErrCorrupt
			}
			return nil
		}
		count := meta.Get(countKey)
		if len(count) != 8 || binary.BigEndian.Uint64(count) != 0 ||
			meta.Get(latestKey) != nil {
			return ErrConflict
		}
		return meta.Put(fencedModeKey, []byte{2})
	})
}

func (s *Store) FencedProtocol() (bool, error) {
	if s == nil || s.db == nil {
		return false, ErrCorrupt
	}
	var fenced bool
	err := s.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil {
			return ErrCorrupt
		}
		mode := meta.Get(fencedModeKey)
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
