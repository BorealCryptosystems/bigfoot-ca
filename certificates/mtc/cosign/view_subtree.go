// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"context"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// SignSubtree signs only a subtree proven under the CA's current checkpoint
// after the independent guard has confirmed the same checkpoint. The
// checkpoint view is durable; subtree signatures are independently verifiable
// statements and do not add an unbounded persistent signature cache.
func (v *View) SignSubtree(ctx context.Context, start, end uint64,
	hash merkle.Hash, proof []merkle.Hash,
) (Signature, error) {
	if v == nil || v.db == nil || v.signer == nil || v.guard == nil ||
		v.fenced || ctx == nil || ctx.Err() != nil ||
		!merkle.ValidSubtree(start, end) ||
		start == end || len(proof) > 63 {
		return Signature{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	var currentSize uint64
	var currentRoot merkle.Hash
	var checkpointID [32]byte
	err := v.read(func(tx database.ReadTransaction) error {
		meta := viewMeta
		state, err := readViewState(tx)
		if err != nil || end > state.Size || state.Size == 0 {
			return ErrView
		}
		storedID, storedIDErr := viewRecord(tx, meta, viewLatestID)
		if storedIDErr != nil {
			return storedIDErr
		}
		latestID := storedID
		if len(latestID) != 32 {
			return ErrView
		}
		copy(checkpointID[:], latestID)
		currentSize, currentRoot = state.Size, state.Root
		return nil
	})
	if err != nil || !merkle.VerifyConsistency(currentSize, start, end,
		proof, hash, currentRoot) {
		return Signature{}, ErrView
	}
	reservation, found, err := v.guard.Lookup(ctx, checkpointID)
	if err != nil || !found || !reservation.Confirmed ||
		reservation.Candidate.Size != currentSize ||
		reservation.Candidate.Root != currentRoot {
		return Signature{}, ErrView
	}
	return v.signer.Sign(v.origin, 0, start, end, hash)
}
