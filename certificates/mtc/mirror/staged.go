// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"encoding/binary"

	"go.etcd.io/bbolt"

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
	return r.state.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		current, err := readState(meta, r.origin)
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
		if old := meta.Get(pendingKey); old != nil {
			if !bytes.Equal(old, pending) {
				return ErrReplica
			}
			return nil
		}
		logState, err := r.log.State()
		if err != nil || logState.Size != current.Size || logState.Root != current.Root {
			return ErrReplica
		}
		return meta.Put(pendingKey, pending)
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
	err := r.state.View(func(tx *bbolt.Tx) error {
		pending := tx.Bucket(metaBucket).Get(pendingKey)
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
	if err != nil || current.Size != candidate.PreviousSize ||
		current.Root != candidate.PreviousRoot {
		return checkpoint.Candidate{}, 0, false, ErrReplica
	}
	state, err := r.log.State()
	if err != nil || state.Size > candidate.Size {
		return checkpoint.Candidate{}, 0, false, ErrReplica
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
	err := r.state.View(func(tx *bbolt.Tx) error {
		var parseErr error
		candidate, caSignature, parseErr = decodePending(r.origin, r.caName,
			tx.Bucket(metaBucket).Get(pendingKey))
		return parseErr
	})
	if err != nil || candidate.Size != uploadEnd ||
		cosign.Verify(r.caPublic, caSignature, r.origin, 0,
			candidate.Size, candidate.Root) != nil {
		return cosign.Signature{}, 0, false, ErrReplica
	}
	state, err := r.log.State()
	if err != nil || state.Size > uploadEnd || start > state.Size {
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
				return cosign.Signature{}, state.Size, false, ErrReplica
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
			if readErr != nil || !bytes.Equal(old, entries[index-start]) {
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
		return cosign.Signature{}, state.Size, false, ErrReplica
	}
	signature, err := r.signCheckpoint(candidate)
	if err != nil {
		return cosign.Signature{}, state.Size, false, err
	}
	err = r.state.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if !bytes.Equal(meta.Get(pendingKey), encodePending(candidate, caSignature)) {
			return ErrReplica
		}
		if err := meta.Put(caSignatureKey, encodeSignature(caSignature)); err != nil {
			return err
		}
		if err := meta.Put(mirrorSignatureKey, encodeSignature(signature)); err != nil {
			return err
		}
		if err := meta.Put(currentKey, encodeState(candidate.State)); err != nil {
			return err
		}
		key := sizeKey(candidate.Size)
		checkpoints := tx.Bucket(checkpointsBucket)
		if oldRoot := checkpoints.Get(key[:]); oldRoot != nil &&
			!bytes.Equal(oldRoot, candidate.Root[:]) {
			return ErrReplica
		}
		if err := checkpoints.Put(key[:], candidate.Root[:]); err != nil {
			return err
		}
		return meta.Delete(pendingKey)
	})
	if err != nil {
		return cosign.Signature{}, state.Size, false, err
	}
	return signature, state.Size, true, nil
}
