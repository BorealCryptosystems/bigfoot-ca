// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"go.etcd.io/bbolt"
)

var fencedModeKey = []byte("fenced-protocol-v2")

func mirrorModeAllows(meta *bbolt.Bucket, fenced bool) bool {
	if meta == nil {
		return false
	}
	mode := meta.Get(fencedModeKey)
	if fenced {
		return len(mode) == 1 && mode[0] == 2
	}
	return mode == nil
}

// EnableFencedProtocol permanently binds this replica to v2 private RPC.
// A nonempty v1 history is rejected so old effects cannot bypass receipts.
func (r *Replica) EnableFencedProtocol() error {
	if r == nil || r.state == nil || r.log == nil {
		return ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil {
			return ErrReplica
		}
		if mode := meta.Get(fencedModeKey); mode != nil {
			if len(mode) != 1 || mode[0] != 2 {
				return ErrReplica
			}
			return nil
		}
		current, err := readState(meta, r.origin)
		if err != nil {
			return err
		}
		logState, err := r.log.State()
		if err != nil || current.Size != 0 || logState.Size != 0 ||
			meta.Get(pendingKey) != nil || meta.Get(mirrorSignatureKey) != nil {
			return ErrReplica
		}
		return meta.Put(fencedModeKey, []byte{2})
	})
}

func (r *Replica) FencedProtocol() (bool, error) {
	if r == nil || r.state == nil {
		return false, ErrReplica
	}
	var fenced bool
	err := r.state.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil {
			return ErrReplica
		}
		mode := meta.Get(fencedModeKey)
		if mode == nil {
			return nil
		}
		if len(mode) != 1 || mode[0] != 2 {
			return ErrReplica
		}
		fenced = true
		return nil
	})
	return fenced, err
}
