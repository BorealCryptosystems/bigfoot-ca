// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"encoding/binary"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// StageCheckpoint records an authenticated, consistent pending checkpoint.
// It does not cosign. The upload can continue across process restarts.
func (r *Replica) StageCheckpoint(c checkpoint.Candidate, proof []merkle.Hash,
	caSignature cosign.Signature,
) error {
	if r == nil {
		return ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil || r.log == nil || c.Origin != r.origin ||
		c.Validate() != nil || caSignature.Name != r.caName ||
		cosign.Verify(r.caPublic, caSignature, r.origin, 0, c.Size, c.Root) != nil {
		return ErrReplica
	}
	return r.write(func(tx database.WriteTransaction) error {
		meta := metaBucket
		current, err := readState(tx, r.origin)
		if err != nil {
			return err
		}
		if current.Size == c.Size && current.Root == c.Root {
			return nil
		}
		if current.Size != c.PreviousSize || current.Root != c.PreviousRoot {
			return ErrReplica
		}
		if current.Size == 0 {
			if len(proof) != 0 {
				return ErrReplica
			}
		} else if !merkle.VerifyConsistency(c.Size, 0, current.Size,
			proof, current.Root, c.Root) {
			return ErrReplica
		}
		pending := encodePending(c, caSignature)
		storedPending, storedPendingErr := mirrorRecord(tx, meta, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if old := storedPending; old != nil {
			if !bytes.Equal(old, pending) {
				return ErrReplica
			}
			return nil
		}
		logState, err := r.log.State()
		if err != nil {
			return err
		}
		if logState.Size != current.Size || logState.Root != current.Root {
			return ledger.ErrCorrupt
		}
		return tx.Set(meta, pendingKey, pending)
	})
}

// Pending reports the checkpoint currently awaiting entries and the next
// missing log index. A mirror with no pending checkpoint refuses uploads.
func (r *Replica) Pending() (checkpoint.Candidate, uint64, bool, error) {
	if r == nil || r.state == nil || r.log == nil {
		return checkpoint.Candidate{}, 0, false, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var candidate checkpoint.Candidate
	var found bool
	err := r.read(func(tx database.ReadTransaction) error {
		storedPending, storedPendingErr := mirrorRecord(tx, metaBucket, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		pending := storedPending
		if pending == nil {
			return nil
		}
		var err error
		candidate, _, err = decodePending(r.origin, r.caName, pending)
		found = err == nil
		return err
	})
	if err != nil || !found {
		return candidate, 0, found, err
	}
	current, err := r.State()
	if err != nil {
		return checkpoint.Candidate{}, 0, false, err
	}
	if current.Size != candidate.PreviousSize ||
		current.Root != candidate.PreviousRoot {
		return checkpoint.Candidate{}, 0, false, ledger.ErrCorrupt
	}
	state, err := r.log.State()
	if err != nil {
		return checkpoint.Candidate{}, 0, false, err
	}
	if state.Size > candidate.Size {
		return checkpoint.Candidate{}, 0, false, ledger.ErrCorrupt
	}
	return candidate, state.Size, true, nil
}

func decodePending(origin, caName string, data []byte) (checkpoint.Candidate, cosign.Signature, error) {
	if len(data) != pendingBytes {
		return checkpoint.Candidate{}, cosign.Signature{}, ErrReplica
	}
	c := checkpoint.Candidate{
		State: checkpoint.State{
			Origin: origin, Size: binary.BigEndian.Uint64(data[:8]),
		},
		PreviousSize: binary.BigEndian.Uint64(data[40:48]),
	}
	copy(c.Root[:], data[8:40])
	copy(c.PreviousRoot[:], data[48:80])
	if c.Validate() != nil {
		return checkpoint.Candidate{}, cosign.Signature{}, ErrReplica
	}
	sig, err := decodeSignature(caName, data[80:])
	return c, sig, err
}

// AddPackage verifies the C2SP subtree proof before durably committing one
// aligned package of at most 256 entries. Empty entries finalize an already
// complete upload after a process interruption.
func (r *Replica) AddPackage(uploadEnd, start uint64, entries [][]byte,
	proof []merkle.Hash,
) (cosign.Signature, uint64, bool, error) {
	if r == nil || r.state == nil || r.log == nil {
		return cosign.Signature{}, 0, false, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var candidate checkpoint.Candidate
	var caSignature cosign.Signature
	err := r.read(func(tx database.ReadTransaction) error {
		var parseErr error
		storedPending, storedPendingErr := mirrorRecord(tx, metaBucket, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if storedPending == nil {
			// A concurrent finalization can remove the pending entry.
			return ErrReplica
		}
		candidate, caSignature, parseErr = decodePending(r.origin, r.caName,
			storedPending)
		if parseErr != nil {
			return ledger.ErrCorrupt
		}
		return nil
	})
	if err != nil {
		return cosign.Signature{}, 0, false, err
	}
	if candidate.Size != uploadEnd {
		return cosign.Signature{}, 0, false, ErrReplica
	}
	if cosign.Verify(r.caPublic, caSignature, r.origin, 0, candidate.Size, candidate.Root) != nil {
		return cosign.Signature{}, 0, false, ledger.ErrCorrupt
	}
	state, err := r.log.State()
	if err != nil {
		return cosign.Signature{}, 0, false, err
	}
	if state.Size > uploadEnd {
		return cosign.Signature{}, 0, false, ledger.ErrCorrupt
	}
	if start > state.Size {
		return cosign.Signature{}, 0, false, ErrReplica
	}
	if len(entries) != 0 {
		end := start + uint64(len(entries))
		if len(entries) > 256 || end < start || end > uploadEnd ||
			(start/256) != ((end-1)/256) || len(proof) > 63 {
			return cosign.Signature{}, state.Size, false, ErrReplica
		}
		roundedStart := start / 256 * 256
		all := make([][]byte, 0, end-roundedStart)
		for index := roundedStart; index < start; index++ {
			entry, readErr := r.log.Entry(index)
			if readErr != nil {
				return cosign.Signature{}, state.Size, false, readErr
			}
			all = append(all, entry)
		}
		all = append(all, entries...)
		tree, treeErr := merkle.NewTree(all, 256)
		if treeErr != nil || !merkle.VerifyConsistency(uploadEnd, roundedStart,
			end, proof, tree.Root(), candidate.Root) {
			return cosign.Signature{}, state.Size, false, ErrReplica
		}
		for index := start; index < state.Size && index < end; index++ {
			old, readErr := r.log.Entry(index)
			if readErr != nil {
				return cosign.Signature{}, state.Size, false, readErr
			}
			if !bytes.Equal(old, entries[index-start]) {
				return cosign.Signature{}, state.Size, false, ErrReplica
			}
		}
		if end > state.Size {
			newEntries := entries[state.Size-start:]
			records := make([]ledger.Record, 0, len(newEntries))
			for offset, entry := range newEntries {
				index := state.Size + uint64(offset)
				records = append(records, ledger.Record{
					RequestID: ledger.MirrorRecordID(r.origin, index, entry),
					Wire:      entry,
				})
			}
			if err := r.log.AppendAuthenticatedPackage(records); err != nil {
				return cosign.Signature{}, state.Size, false, err
			}
			state, err = r.log.State()
			if err != nil {
				return cosign.Signature{}, 0, false, err
			}
		}
	}
	if state.Size != uploadEnd {
		return cosign.Signature{}, state.Size, false, nil
	}
	if state.Root != candidate.Root {
		return cosign.Signature{}, state.Size, false, ledger.ErrCorrupt
	}
	signature, err := r.signCheckpoint(candidate)
	if err != nil {
		return cosign.Signature{}, state.Size, false, err
	}
	err = r.write(func(tx database.WriteTransaction) error {
		meta := metaBucket
		storedPending, storedPendingErr := mirrorRecord(tx, meta, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if !bytes.Equal(storedPending, encodePending(candidate, caSignature)) {
			return ErrReplica
		}
		if err := tx.Set(meta, caSignatureKey, encodeSignature(caSignature)); err != nil {
			return err
		}
		if err := tx.Set(meta, mirrorSignatureKey, encodeSignature(signature)); err != nil {
			return err
		}
		if err := tx.Set(meta, currentKey, encodeState(candidate.State)); err != nil {
			return err
		}
		key := sizeKey(candidate.Size)
		checkpoints := checkpointsBucket
		storedRoot, storedRootErr := mirrorRecord(tx, checkpoints, key[:])
		if storedRootErr != nil {
			return storedRootErr
		}
		if oldRoot := storedRoot; oldRoot != nil &&
			!bytes.Equal(oldRoot, candidate.Root[:]) {
			return ledger.ErrCorrupt
		}
		if err := tx.Set(checkpoints, key[:], candidate.Root[:]); err != nil {
			return err
		}
		return tx.Del(meta, pendingKey)
	})
	if err != nil {
		return cosign.Signature{}, state.Size, false, err
	}
	return signature, state.Size, true, nil
}
