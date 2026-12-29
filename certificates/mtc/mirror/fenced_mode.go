// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"github.com/smallstep/nosql/database"
)

var fencedModeKey = []byte("fenced-protocol-v2")

func checkMirrorMode(tx database.ReadTransaction, fenced bool) error {
	mode, err := mirrorRecord(tx, metaBucket, fencedModeKey)
	if err != nil {
		return err
	}
	if fenced && len(mode) == 1 && mode[0] == 2 || !fenced && mode == nil {
		return nil
	}
	return ErrReplica
}

// EnableFencedProtocol permanently binds this replica to v2 private RPC.
// A nonempty v1 history is rejected so old effects cannot bypass receipts.
func (r *Replica) EnableFencedProtocol() error {
	if r == nil || r.state == nil || r.log == nil {
		return ErrReplica
	}
	if r.family != nil {
		fenced, err := r.family.FencedProtocol()
		if err != nil {
			return err
		}
		if !fenced {
			return ErrReplica
		}
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.write(func(tx database.WriteTransaction) error {
		meta := metaBucket
		storedMode, storedModeErr := mirrorRecord(tx, meta, fencedModeKey)
		if storedModeErr != nil {
			return storedModeErr
		}
		if mode := storedMode; mode != nil {
			if len(mode) != 1 || mode[0] != 2 {
				return ErrReplica
			}
			return nil
		}
		current, err := readState(tx, r.origin)
		if err != nil {
			return err
		}
		logState, err := r.log.State()
		storedPending, storedPendingErr := mirrorRecord(tx, meta, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		storedMirrorSignature, storedMirrorSignatureErr := mirrorRecord(tx, meta, mirrorSignatureKey)
		if storedMirrorSignatureErr != nil {
			return storedMirrorSignatureErr
		}
		if err != nil || current.Size != 0 || logState.Size != 0 ||
			storedPending != nil || storedMirrorSignature != nil {
			return ErrReplica
		}
		return tx.Set(meta, fencedModeKey, []byte{2})
	})
}

func (r *Replica) FencedProtocol() (bool, error) {
	if r == nil || r.state == nil {
		return false, ErrReplica
	}
	var fenced bool
	err := r.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		storedMode, storedModeErr := mirrorRecord(tx, meta, fencedModeKey)
		if storedModeErr != nil {
			return storedModeErr
		}
		mode := storedMode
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
