// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const SubtreeSignEffectKind byte = 11

type subtreeSignInput struct {
	Origin     string
	Start      uint64
	End        uint64
	Hash       merkle.Hash
	SignerName string
	SignerHash [32]byte
}

func subtreeSignClaim(generation uint64, origin string,
	start, end uint64, hash merkle.Hash,
	signer *Signer,
) (effect.Claim, error) {
	if generation == 0 || origin == "" ||
		!merkle.ValidSubtree(start, end) || start == end ||
		signer == nil || signer.public == nil ||
		!validName(signer.name) {
		return effect.Claim{}, effect.ErrInvalid
	}
	digest, err := effect.PayloadDigest(SubtreeSignEffectKind,
		subtreeSignInput{
			Origin: origin, Start: start, End: end, Hash: hash,
			SignerName: signer.name,
			SignerHash: sha256.Sum256(signer.public.Bytes()),
		})
	if err != nil {
		return effect.Claim{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-ca-subtree-sign-id/v2\x00"))
	var position [8]byte
	binary.BigEndian.PutUint64(position[:], uint64(len(origin)))
	_, _ = h.Write(position[:])
	_, _ = h.Write([]byte(origin))
	binary.BigEndian.PutUint64(position[:], start)
	_, _ = h.Write(position[:])
	binary.BigEndian.PutUint64(position[:], end)
	_, _ = h.Write(position[:])
	_, _ = h.Write(hash[:])
	binary.BigEndian.PutUint64(position[:], uint64(len(signer.name)))
	_, _ = h.Write(position[:])
	_, _ = h.Write([]byte(signer.name))
	keyHash := sha256.Sum256(signer.public.Bytes())
	_, _ = h.Write(keyHash[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return effect.Claim{
		Generation: generation,
		ID:         id,
		Digest:     digest,
		Kind:       SubtreeSignEffectKind,
	}, nil
}

func (v *View) fencedSubtreeReference() (
	checkpoint.State, [32]byte, error,
) {
	var state checkpoint.State
	var id [32]byte
	err := v.read(func(tx database.ReadTransaction) error {
		meta := viewMeta
		storedPending, storedPendingErr := viewRecord(tx, meta, viewPending)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if storedPending != nil {
			return ErrView
		}
		var err error
		state, err = readViewState(tx)
		if err != nil || state.Size == 0 {
			return ErrView
		}
		storedID, storedIDErr := viewRecord(tx, meta, viewLatestID)
		if storedIDErr != nil {
			return storedIDErr
		}
		latestID := storedID
		if len(latestID) != len(id) {
			return ErrView
		}
		copy(id[:], latestID)
		return nil
	})
	return state, id, err
}

func (v *View) fencedSubtreeLocal(claim effect.Claim) (
	effect.Result, bool, error,
) {
	var result effect.Result
	var found bool
	err := v.read(func(tx database.ReadTransaction) error {
		var err error
		result, found, err = effect.LookupTransaction(tx, claim.ID)
		return err
	})
	return result, found, err
}

func exactSubtreeSignature(wire []byte, signer *Signer,
	origin string, start, end uint64, hash merkle.Hash,
) (Signature, error) {
	if len(wire) == 0 || len(wire) > 16<<10 {
		return Signature{}, ErrView
	}
	var signature Signature
	if json.Unmarshal(wire, &signature) != nil {
		return Signature{}, ErrView
	}
	canonical, err := json.Marshal(signature)
	if err != nil || !bytes.Equal(canonical, wire) ||
		signature.Name != signer.name || signature.Timestamp != 0 ||
		Verify(signer.public, signature, origin, start, end, hash) != nil {
		return Signature{}, ErrView
	}
	return signature, nil
}

// SignSubtreeFenced obtains a durable SQL claim and a separate CA-view
// one-shot intent before calling the HSM. A pending intent cannot sign again.
// A complete local signature can repair a pending SQL result without HSM use.
func (v *View) SignSubtreeFenced(ctx context.Context,
	effects effect.Claimer, start, end uint64,
	hash merkle.Hash, proof []merkle.Hash,
) (Signature, effect.Claim, error) {
	if v == nil || !v.fenced || v.db == nil || v.signer == nil ||
		v.guard == nil || effects == nil || ctx == nil ||
		ctx.Err() != nil {
		return Signature{}, effect.Claim{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	reference, referenceID, err := v.fencedSubtreeReference()
	if err != nil || end > reference.Size ||
		!merkle.VerifyConsistency(reference.Size, start, end,
			proof, hash, reference.Root) {
		return Signature{}, effect.Claim{}, ErrView
	}
	reservation, found, err := v.guard.Lookup(ctx, referenceID)
	if err != nil || !found || !reservation.Confirmed ||
		reservation.ID != referenceID ||
		reservation.Candidate.State != reference {
		return Signature{}, effect.Claim{}, ErrView
	}
	claim, err := subtreeSignClaim(effects.Generation(), v.origin,
		start, end, hash, v.signer)
	if err != nil {
		return Signature{}, effect.Claim{}, err
	}
	reader, ok := effects.(interface {
		CompletedEffect([32]byte) (effect.Claim, []byte, error)
	})
	if !ok {
		return Signature{}, claim, effect.ErrInvalid
	}
	historical, historicalWire, historicalErr := reader.CompletedEffect(claim.ID)
	stored, complete, resultErr := effects.Result(claim)
	local, localFound, localErr := v.fencedSubtreeLocal(claim)
	if localErr != nil {
		return Signature{}, claim, localErr
	}
	if historicalErr == nil {
		if historical.ID != claim.ID || historical.Kind != claim.Kind ||
			historical.Digest != claim.Digest || !localFound ||
			!local.Complete || local.Claim != historical ||
			!bytes.Equal(local.Bytes, historicalWire) {
			return Signature{}, claim, effect.ErrConflict
		}
		signature, err := exactSubtreeSignature(historicalWire,
			v.signer, v.origin, start, end, hash)
		return signature, historical, err
	}
	if complete {
		if resultErr != nil || !localFound || !local.Complete ||
			local.Claim != claim ||
			!bytes.Equal(local.Bytes, stored) {
			return Signature{}, claim, ErrView
		}
		signature, err := exactSubtreeSignature(stored, v.signer,
			v.origin, start, end, hash)
		return signature, claim, err
	}
	if resultErr == nil {
		if !localFound || !local.Complete || local.Claim != claim {
			return Signature{}, claim, effect.ErrUnresolved
		}
		signature, err := exactSubtreeSignature(local.Bytes,
			v.signer, v.origin, start, end, hash)
		if err != nil {
			return Signature{}, claim, err
		}
		if err := effects.Complete(claim, local.Bytes); err != nil {
			return Signature{}, claim, err
		}
		return signature, claim, nil
	}
	if localFound {
		return Signature{}, claim, effect.ErrUnresolved
	}
	if err := effects.Claim(claim); err != nil {
		return Signature{}, claim, errors.Join(resultErr, err)
	}
	var first bool
	err = v.write(func(tx database.WriteTransaction) error {
		_, first, err = effect.BeginTransaction(tx, claim)
		return err
	})
	if err != nil || !first {
		return Signature{}, claim, errors.Join(err, effect.ErrUnresolved)
	}
	signature, err := v.signer.Sign(v.origin, 0, start, end, hash)
	if err != nil {
		return Signature{}, claim, err
	}
	wire, err := json.Marshal(signature)
	if err != nil {
		return Signature{}, claim, err
	}
	if _, err := exactSubtreeSignature(wire, v.signer,
		v.origin, start, end, hash); err != nil {
		return Signature{}, claim, err
	}
	if err := v.write(func(tx database.WriteTransaction) error {
		return effect.CompleteTransaction(tx, claim, wire)
	}); err != nil {
		return Signature{}, claim, err
	}
	if err := effects.Complete(claim, wire); err != nil {
		return Signature{}, claim, err
	}
	return signature, claim, nil
}
