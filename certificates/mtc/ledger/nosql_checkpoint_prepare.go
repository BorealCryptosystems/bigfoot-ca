// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

func encodeNoSQLPublished(state checkpoint.State) []byte {
	wire := make([]byte, stateBytes)
	binary.BigEndian.PutUint64(wire[:8], state.Size)
	copy(wire[8:], state.Root[:])
	return wire
}

func (j *NoSQLJournal) previewPrepare(maxBatch uint64) (
	Prepared, bool, bool, error,
) {
	if j == nil || maxBatch == 0 || maxBatch > j.maxEntries {
		return Prepared{}, false, false, checkpoint.ErrInvalid
	}
	pending, found, err := j.Pending()
	if err != nil {
		return Prepared{}, false, false, err
	}
	if found {
		return pending, true, true, nil
	}
	published, err := j.Published()
	if err != nil {
		return Prepared{}, false, false, err
	}
	state, err := j.State()
	if err != nil || published.Size > state.Size {
		return Prepared{}, false, false, ErrCorrupt
	}
	if state.Size == published.Size {
		return Prepared{}, false, false, nil
	}
	end := published.Size + maxBatch
	if end < published.Size || end > state.Size {
		end = state.Size
	}
	root, err := j.RootAt(end)
	if err != nil {
		return Prepared{}, false, false, err
	}
	candidate := checkpoint.Candidate{
		State: checkpoint.State{
			Origin: j.origin, Size: end, Root: root,
		},
		PreviousSize: published.Size,
		PreviousRoot: published.Root,
	}
	id, err := candidate.ID()
	if err != nil {
		return Prepared{}, false, false, err
	}
	return Prepared{ID: id, Candidate: candidate}, true, false, nil
}

func (j *NoSQLJournal) prepareExact(prepared Prepared) error {
	if j == nil || j.db == nil || !validPrepared(prepared) ||
		prepared.Candidate.Origin != j.origin {
		return ErrConflict
	}
	if _, found, err := j.Pending(); err != nil || found {
		return errors.Join(err, ErrConflict)
	}
	published, err := j.Published()
	if err != nil || published.Size != prepared.Candidate.PreviousSize ||
		published.Root != prepared.Candidate.PreviousRoot {
		return ErrConflict
	}
	state, frontier, err := j.readState()
	if err != nil || state.Size < prepared.Candidate.Size {
		return ErrConflict
	}
	root, err := j.RootAt(prepared.Candidate.Size)
	if err != nil || root != prepared.Candidate.Root {
		return ErrConflict
	}
	tx := new(database.Tx)
	tx.Cmp(noSQLJournalTable, noSQLPublishedKey,
		encodeNoSQLPublished(published))
	tx.Cmp(noSQLJournalTable, noSQLStateKey,
		encodeNoSQLState(state, frontier))
	tx.Cmp(noSQLJournalTable, noSQLPendingKey, nil)
	tx.Set(noSQLJournalTable, noSQLPendingKey,
		encodePrepared(prepared))
	return j.db.Update(tx)
}

// Prepare durably reserves one local checkpoint candidate before any external
// guard call or signature. A retry reuses the exact pending candidate.
func (j *NoSQLJournal) Prepare(maxBatch uint64) (Prepared, bool, error) {
	if j == nil || j.db == nil || j.fenced {
		return Prepared{}, false, checkpoint.ErrInvalid
	}
	prepared, found, pending, err := j.previewPrepare(maxBatch)
	if err != nil || !found || pending {
		return prepared, found, err
	}
	mutationErr := j.prepareExact(prepared)
	current, exists, readErr := j.Pending()
	if readErr == nil && exists {
		return current, true, nil
	}
	if readErr == nil && errors.Is(mutationErr, database.ErrCompareFailed) {
		return Prepared{}, false, ErrConflict
	}
	return Prepared{}, false, errors.Join(mutationErr, readErr, ErrUncertain)
}

// PrepareFenced persists an exact local candidate before claiming the
// corresponding SQL effect. A pending candidate is safe to retry because
// preparing it performs no external signature or RPC.
func (j *NoSQLJournal) PrepareFenced(effects effect.Claimer,
	maxBatch uint64,
) (Prepared, bool, effect.Claim, error) {
	if j == nil || !j.fenced || nilNoSQLDependency(effects) ||
		effects.Generation() == 0 {
		return Prepared{}, false, effect.Claim{}, ErrConflict
	}
	prepared, found, pending, err := j.previewPrepare(maxBatch)
	if err != nil || !found {
		return Prepared{}, false, effect.Claim{}, err
	}
	if !pending {
		mutationErr := j.prepareExact(prepared)
		current, exists, readErr := j.Pending()
		if readErr != nil || !exists || current != prepared {
			if errors.Is(mutationErr, database.ErrCompareFailed) &&
				readErr == nil && !exists {
				return Prepared{}, false, effect.Claim{}, ErrConflict
			}
			return Prepared{}, false, effect.Claim{},
				errors.Join(mutationErr, readErr, ErrUncertain)
		}
	}
	claim, err := PrepareClaim(effects.Generation(), prepared)
	if err != nil {
		return Prepared{}, false, effect.Claim{}, err
	}
	want, err := checkpointResult(prepared, "prepared")
	if err != nil {
		return Prepared{}, false, claim, err
	}
	stored, complete, resultErr := effects.Result(claim)
	if complete {
		if resultErr != nil || !bytes.Equal(stored, want) {
			return Prepared{}, false, claim, ErrConflict
		}
		return prepared, true, claim, nil
	}
	if resultErr != nil {
		if err := effects.Claim(claim); err != nil {
			return Prepared{}, false, claim, errors.Join(resultErr, err)
		}
	}
	if err := effects.Complete(claim, want); err != nil {
		return Prepared{}, false, claim, err
	}
	current, exists, err := j.Pending()
	if err != nil || !exists || current != prepared {
		return Prepared{}, false, claim, errors.Join(err, ErrConflict)
	}
	return prepared, true, claim, nil
}
