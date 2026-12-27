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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// CheckpointSignEffectKind identifies one CA cosignature, distinct from the
// Guard, Mirror, journal and public distribution effects.
const CheckpointSignEffectKind byte = 8

type checkpointSignInput struct {
	ID         [32]byte
	Candidate  checkpoint.Candidate
	Proof      []merkle.Hash
	Timestamp  uint64
	SignerName string
	SignerHash [32]byte
}

// CheckpointSignClaim binds a single checkpoint and signer to the exact
// signing input. The ID excludes the timestamp so a changed timestamp after
// an uncertain call conflicts with the original claim instead of signing a
// second statement for the same candidate.
func CheckpointSignClaim(generation uint64, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
	timestamp uint64, signer *Signer,
) (effect.Claim, error) {
	candidateID, err := candidate.ID()
	if generation == 0 || id == [32]byte{} || id != candidateID ||
		timestamp == 0 || len(proof) > 63 || signer == nil ||
		signer.public == nil || !validName(signer.name) || err != nil {
		return effect.Claim{}, effect.ErrInvalid
	}
	digest, err := effect.PayloadDigest(CheckpointSignEffectKind,
		checkpointSignInput{
			ID: id, Candidate: candidate, Proof: proof,
			Timestamp: timestamp, SignerName: signer.name,
			SignerHash: sha256.Sum256(signer.public.Bytes()),
		})
	if err != nil {
		return effect.Claim{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-ca-checkpoint-sign-id/v2\x00"))
	_, _ = h.Write(id[:])
	var effectID [32]byte
	copy(effectID[:], h.Sum(nil))
	return effect.Claim{
		Generation: generation,
		ID:         effectID,
		Digest:     digest,
		Kind:       CheckpointSignEffectKind,
	}, nil
}

// CheckpointSignClaim derives the expected effect from this view's signer.
// It does not access the HSM or reserve a new effect.
func (v *View) CheckpointSignClaim(generation uint64, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
	timestamp uint64,
) (effect.Claim, error) {
	if v == nil || !v.fenced || v.signer == nil {
		return effect.Claim{}, ErrView
	}
	return CheckpointSignClaim(generation, id, candidate,
		proof, timestamp, v.signer)
}

// FencedPublicKeyBytes returns the CA key identity used by this view.
func (v *View) FencedPublicKeyBytes() []byte {
	if v == nil || !v.fenced || v.signer == nil ||
		v.signer.public == nil {
		return nil
	}
	return bytes.Clone(v.signer.public.Bytes())
}

// FencedGuardReader prevents a SQL view from falling back to the legacy
// Guard lookup route when it verifies the independent reservation.
type FencedGuardReader interface {
	LookupFenced(context.Context, [32]byte) (guard.Reservation, bool, error)
}

type fencedGuardAdapter struct {
	FencedGuardReader
}

func (g fencedGuardAdapter) Lookup(ctx context.Context,
	id [32]byte,
) (guard.Reservation, bool, error) {
	return g.LookupFenced(ctx, id)
}

// OpenFencedView refuses the legacy signing entry point and uses only the
// Guard's fenced lookup route.
func OpenFencedView(path, origin string, signer *Signer,
	guardReader FencedGuardReader,
) (*View, error) {
	if guardReader == nil {
		return nil, ErrView
	}
	view, err := OpenView(path, origin, signer,
		fencedGuardAdapter{FencedGuardReader: guardReader})
	if err != nil {
		return nil, err
	}
	if err := view.write(func(tx database.WriteTransaction) error {
		meta := viewMeta
		storedMarker, storedMarkerErr := viewRecord(tx, meta, viewFencedMarker)
		if storedMarkerErr != nil {
			return storedMarkerErr
		}
		if marker := storedMarker; marker == nil {
			state, err := readViewState(tx)
			storedPending, storedPendingErr := viewRecord(tx, meta, viewPending)
			if storedPendingErr != nil {
				return storedPendingErr
			}
			storedID, storedIDErr := viewRecord(tx, meta, viewLatestID)
			if storedIDErr != nil {
				return storedIDErr
			}
			storedSignature, storedSignatureErr := viewRecord(tx, meta, viewSignature)
			if storedSignatureErr != nil {
				return storedSignatureErr
			}
			if err != nil || state.Size != 0 ||
				state.Root != merkle.EmptyHash() ||
				storedPending != nil ||
				storedID != nil ||
				storedSignature != nil {
				return ErrView
			}
		} else if !bytes.Equal(marker, []byte("v2")) {
			return ErrView
		}
		if err := effect.InitTransaction(tx); err != nil {
			return err
		}
		return tx.Set(meta, viewFencedMarker, []byte("v2"))
	}); err != nil {
		return nil, errors.Join(err, view.Close())
	}
	view.fenced = true
	return view, nil
}

func (v *View) fencedLocalSignature(id [32]byte,
	candidate checkpoint.Candidate,
) (Signature, bool, bool, error) {
	var signature Signature
	var signed, pending bool
	err := v.read(func(tx database.ReadTransaction) error {
		meta := viewMeta
		state, err := readViewState(tx)
		if err != nil {
			return err
		}
		if state == candidate.State {
			storedID, storedIDErr := viewRecord(tx, meta, viewLatestID)
			if storedIDErr != nil {
				return storedIDErr
			}
			storedPending, storedPendingErr := viewRecord(tx, meta, viewPending)
			if storedPendingErr != nil {
				return storedPendingErr
			}
			if !bytes.Equal(storedID, id[:]) ||
				storedPending != nil {
				return ErrView
			}
			storedSignature, storedSignatureErr := viewRecord(tx, meta, viewSignature)
			if storedSignatureErr != nil {
				return storedSignatureErr
			}
			data := storedSignature
			if len(data) != 8+2420 {
				return ErrView
			}
			signature = Signature{
				Name:      v.signer.name,
				Timestamp: binary.BigEndian.Uint64(data[:8]),
				Bytes:     bytes.Clone(data[8:]),
			}
			signed = true
			return nil
		}
		if state.Size != candidate.PreviousSize ||
			state.Root != candidate.PreviousRoot {
			return ErrView
		}
		storedPending, storedPendingErr := viewRecord(tx, meta, viewPending)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if data := storedPending; data != nil {
			if !matchesPending(data, id, candidate) {
				return ErrView
			}
			pending = true
		}
		return nil
	})
	if err != nil {
		return Signature{}, false, false, err
	}
	if signed && Verify(v.signer.public, signature, v.origin,
		0, candidate.Size, candidate.Root) != nil {
		return Signature{}, false, false, ErrView
	}
	return signature, signed, pending, nil
}

// FencedSignature reads the exact durable CA signature and its candidate ID.
// A pending or different candidate is never interpreted as a completed sign.
func (v *View) FencedSignature(id [32]byte,
	candidate checkpoint.Candidate,
) (Signature, error) {
	if v == nil || !v.fenced || v.db == nil || v.signer == nil ||
		candidate.Origin != v.origin || !validPreparedCandidate(id, candidate) {
		return Signature{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	signature, signed, pending, err := v.fencedLocalSignature(id, candidate)
	if err != nil || !signed || pending {
		return Signature{}, ErrView
	}
	return signature, nil
}

func validPreparedCandidate(id [32]byte,
	candidate checkpoint.Candidate,
) bool {
	want, err := candidate.ID()
	return err == nil && id == want
}

func exactCheckpointSignature(wire []byte, local Signature,
	candidate checkpoint.Candidate, signer *Signer, timestamp uint64,
) bool {
	if len(wire) == 0 || len(wire) > 16<<10 {
		return false
	}
	var recorded Signature
	if json.Unmarshal(wire, &recorded) != nil {
		return false
	}
	canonical, err := json.Marshal(recorded)
	return err == nil && bytes.Equal(canonical, wire) &&
		recorded.Name == signer.name && recorded.Timestamp == timestamp &&
		local.Name == signer.name && local.Timestamp == timestamp &&
		bytes.Equal(recorded.Bytes, local.Bytes) &&
		Verify(signer.public, recorded, candidate.Origin, 0,
			candidate.Size, candidate.Root) == nil
}

// SignCheckpointFenced claims a single SQL effect on the pinned owner lease
// before invoking the CA signer. A prior incomplete claim is reconciled only
// from a verified signature already durable in the independent view; it never
// invokes the signer again. An unresolved HSM or bbolt result blocks progress.
func (v *View) SignCheckpointFenced(ctx context.Context,
	effects effect.Claimer, id [32]byte, candidate checkpoint.Candidate,
	proof []merkle.Hash, timestamp uint64,
) (Signature, effect.Claim, error) {
	if ctx == nil || ctx.Err() != nil || v == nil || v.db == nil ||
		v.signer == nil || v.guard == nil || effects == nil ||
		!v.fenced || candidate.Origin != v.origin {
		return Signature{}, effect.Claim{}, ErrView
	}
	claim, err := CheckpointSignClaim(effects.Generation(), id,
		candidate, proof, timestamp, v.signer)
	if err != nil {
		return Signature{}, effect.Claim{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	stored, complete, resultErr := effects.Result(claim)
	local, signed, pending, err := v.fencedLocalSignature(id, candidate)
	if err != nil {
		return Signature{}, claim, err
	}
	if complete {
		if resultErr != nil {
			return Signature{}, claim, resultErr
		}
		if !signed || !exactCheckpointSignature(stored, local,
			candidate, v.signer, timestamp) {
			return Signature{}, claim, ErrView
		}
		return local, claim, nil
	}
	if resultErr == nil {
		if !signed || local.Timestamp != timestamp {
			return Signature{}, claim, effect.ErrUnresolved
		}
		wire, err := json.Marshal(local)
		if err != nil || effects.Complete(claim, wire) != nil {
			return Signature{}, claim, effect.ErrUnresolved
		}
		return local, claim, nil
	}
	if signed || pending {
		return Signature{}, claim, effect.ErrUnresolved
	}
	reservation, found, err := v.guard.Lookup(ctx, id)
	if err != nil || !found || reservation.ID != id ||
		reservation.Candidate != candidate {
		return Signature{}, claim, ErrView
	}
	if err := effects.Claim(claim); err != nil {
		return Signature{}, claim, errors.Join(resultErr, err)
	}
	signature, err := v.signCheckpoint(ctx, id, candidate, proof, timestamp)
	if err != nil {
		return Signature{}, claim, err
	}
	if signature.Name != v.signer.name || signature.Timestamp != timestamp ||
		Verify(v.signer.public, signature, v.origin, 0,
			candidate.Size, candidate.Root) != nil {
		return Signature{}, claim, ErrView
	}
	wire, err := json.Marshal(signature)
	if err != nil {
		return Signature{}, claim, err
	}
	if err := effects.Complete(claim, wire); err != nil {
		return Signature{}, claim, err
	}
	return signature, claim, nil
}
