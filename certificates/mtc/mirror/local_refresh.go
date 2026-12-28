// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/smallstep/nosql/database"
)

// Only the latest public pair is cached. On restart the immutable original
// checkpoint remains the reference for a fresh exchange.
type localAttestation struct {
	state  checkpoint.State
	ca     cosign.Signature
	mirror cosign.Signature
}

// RefreshLocalCheckpoint signs neither a proposed tree nor a historical
// prefix. The mirror checks its own durable head and chooses its own time.
func (r *Replica) RefreshLocalCheckpoint(ctx context.Context, state checkpoint.State, ca cosign.Signature) (cosign.Signature, error) {
	if r == nil || r.state == nil || r.signer == nil || ctx == nil || ctx.Err() != nil ||
		state.Origin != r.origin || state.Size == 0 || state.Validate() != nil ||
		ca.Timestamp == 0 || ca.Name != r.caName || cosign.Verify(r.caPublic, ca, r.origin, 0, state.Size, state.Root) != nil {
		return cosign.Signature{}, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	current, err := r.State()
	if err != nil || current != state {
		return cosign.Signature{}, ErrReplica
	}
	head, err := r.log.State()
	if err != nil || head != state {
		return cosign.Signature{}, ErrReplica
	}
	now := time.Now().Unix()
	if now <= 0 || ca.Timestamp > uint64(now) {
		return cosign.Signature{}, ErrReplica
	}
	err = r.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		if err := checkMirrorMode(tx, false); err != nil {
			return err
		}
		storedPending, storedPendingErr := mirrorRecord(tx, meta, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if storedPending != nil {
			return ErrReplica
		}
		storedCASignature, storedCASignatureErr := mirrorRecord(tx, meta, caSignatureKey)
		if storedCASignatureErr != nil {
			return storedCASignatureErr
		}
		original, err := decodeSignature(r.caName, storedCASignature)
		if err != nil || original.Timestamp > ca.Timestamp ||
			cosign.Verify(r.caPublic, original, r.origin, 0, state.Size, state.Root) != nil {
			return ErrReplica
		}
		storedMirrorSignature, storedMirrorSignatureErr := mirrorRecord(tx, meta, mirrorSignatureKey)
		if storedMirrorSignatureErr != nil {
			return storedMirrorSignatureErr
		}
		prior, err := decodeSignature(r.signer.PublicName(), storedMirrorSignature)
		if err != nil || prior.Timestamp > uint64(now) ||
			cosign.Verify(r.signer.Public(), prior, r.origin, 0, state.Size, state.Root) != nil {
			return ErrReplica
		}
		return nil
	})
	if err != nil {
		return cosign.Signature{}, err
	}
	if previous := r.refresh; previous != nil && previous.state == state {
		if previous.ca.Timestamp > ca.Timestamp || previous.mirror.Timestamp > uint64(now) {
			return cosign.Signature{}, ErrReplica
		}
		if previous.ca.Timestamp == ca.Timestamp && bytes.Equal(previous.ca.Bytes, ca.Bytes) {
			result := previous.mirror
			result.Bytes = bytes.Clone(result.Bytes)
			return result, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return cosign.Signature{}, err
	}
	sig, err := r.signer.Sign(r.origin, uint64(now), 0, state.Size, state.Root)
	if err != nil {
		return cosign.Signature{}, err
	}
	if err := ctx.Err(); err != nil {
		return cosign.Signature{}, err
	}
	ca.Bytes = bytes.Clone(ca.Bytes)
	cached := sig
	cached.Bytes = bytes.Clone(sig.Bytes)
	r.refresh = &localAttestation{state: state, ca: ca, mirror: cached}
	return sig, nil
}
