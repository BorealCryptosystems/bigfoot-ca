// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

const PrepareEffectKind byte = 9
const PublishEffectKind byte = 10

type prepareEffectInput struct {
	Prepared Prepared
}

type publishEffectInput struct {
	Prepared        Prepared
	Reservation     guard.Reservation
	CASignature     cosign.Signature
	MirrorSignature cosign.Signature
	CAKeyHash       [32]byte
	MirrorKeyHash   [32]byte
}

type checkpointEffectResult struct {
	Version  int      `json:"version"`
	Status   string   `json:"status"`
	Prepared Prepared `json:"prepared"`
}

func checkpointEffectID(kind byte, candidateID [32]byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-journal-checkpoint-id/v2\x00"))
	_, _ = h.Write([]byte{kind})
	_, _ = h.Write(candidateID[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return id
}

func validPrepared(prepared Prepared) bool {
	id, err := prepared.Candidate.ID()
	return err == nil && prepared.ID == id
}

// PrepareClaim identifies one exact candidate. Its stable ID and digest do
// not depend on a mutable batch configuration during later reconciliation.
func PrepareClaim(generation uint64,
	prepared Prepared,
) (effect.Claim, error) {
	if generation == 0 || !validPrepared(prepared) {
		return effect.Claim{}, effect.ErrInvalid
	}
	digest, err := effect.PayloadDigest(PrepareEffectKind,
		prepareEffectInput{Prepared: prepared})
	if err != nil {
		return effect.Claim{}, err
	}
	return effect.Claim{
		Generation: generation,
		ID:         checkpointEffectID(PrepareEffectKind, prepared.ID),
		Digest:     digest,
		Kind:       PrepareEffectKind,
	}, nil
}

// PublishClaim binds the confirmed Guard state, both exact signatures and
// their verified trust keys to the local journal transition.
func PublishClaim(generation uint64, prepared Prepared,
	reservation guard.Reservation,
	caSignature, mirrorSignature cosign.Signature,
	caPublic, mirrorPublic *mldsa.PublicKey,
) (effect.Claim, error) {
	if generation == 0 || !validPrepared(prepared) ||
		caPublic == nil || mirrorPublic == nil ||
		bytes.Equal(caPublic.Bytes(), mirrorPublic.Bytes()) ||
		!reservation.Confirmed || reservation.ID != prepared.ID ||
		reservation.Candidate != prepared.Candidate ||
		caSignature.Name == mirrorSignature.Name ||
		cosign.Verify(caPublic, caSignature, prepared.Candidate.Origin,
			0, prepared.Candidate.Size, prepared.Candidate.Root) != nil ||
		cosign.Verify(mirrorPublic, mirrorSignature,
			prepared.Candidate.Origin, 0,
			prepared.Candidate.Size, prepared.Candidate.Root) != nil {
		return effect.Claim{}, effect.ErrInvalid
	}
	digest, err := effect.PayloadDigest(PublishEffectKind,
		publishEffectInput{
			Prepared: prepared, Reservation: reservation,
			CASignature: caSignature, MirrorSignature: mirrorSignature,
			CAKeyHash:     sha256.Sum256(caPublic.Bytes()),
			MirrorKeyHash: sha256.Sum256(mirrorPublic.Bytes()),
		})
	if err != nil {
		return effect.Claim{}, err
	}
	return effect.Claim{
		Generation: generation,
		ID:         checkpointEffectID(PublishEffectKind, prepared.ID),
		Digest:     digest,
		Kind:       PublishEffectKind,
	}, nil
}

func checkpointResult(prepared Prepared, status string) ([]byte, error) {
	return json.Marshal(checkpointEffectResult{
		Version: 2, Status: status, Prepared: prepared,
	})
}

// CheckpointEffectResultBytes reconstructs the exact local result recorded
// for a completed Prepare or Publish without creating another effect.
func CheckpointEffectResultBytes(prepared Prepared,
	kind byte,
) ([]byte, error) {
	if !validPrepared(prepared) {
		return nil, effect.ErrInvalid
	}
	switch kind {
	case PrepareEffectKind:
		return checkpointResult(prepared, "prepared")
	case PublishEffectKind:
		return checkpointResult(prepared, "published")
	default:
		return nil, effect.ErrInvalid
	}
}

func (j *Journal) previewPrepare(maxBatch uint64) (
	Prepared, bool, bool, error,
) {
	if j == nil || j.db == nil || maxBatch == 0 ||
		maxBatch > j.maxEntries {
		return Prepared{}, false, false, checkpoint.ErrInvalid
	}
	var prepared Prepared
	var found, pending bool
	err := j.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		nodes := nodesBucket
		if tableErr := requireJournalTables(tx, meta, nodes); tableErr != nil {
			return tableErr
		}
		pendingRecord, pendingRecordErr := journalRecord(tx, meta, pendingKey)
		if pendingRecordErr != nil {
			return pendingRecordErr
		}
		if data := pendingRecord; data != nil {
			var err error
			prepared, err = decodePrepared(j.origin, data)
			found, pending = err == nil, err == nil
			return err
		}
		published, err := decodePublished(tx)
		if err != nil {
			return err
		}
		state, err := readState(tx)
		if err != nil || published.Size > state.Size {
			return errors.Join(err, ErrCorrupt)
		}
		priorRoot, err := hashRange(journalNodeReader(tx), 0, published.Size)
		if err != nil || priorRoot != published.Root {
			return errors.Join(err, ErrCorrupt)
		}
		if state.Size == published.Size {
			return nil
		}
		end := published.Size + maxBatch
		if end < published.Size || end > state.Size {
			end = state.Size
		}
		root, err := hashRange(journalNodeReader(tx), 0, end)
		if err != nil {
			return err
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
			return err
		}
		prepared = Prepared{ID: id, Candidate: candidate}
		found = true
		return nil
	})
	return prepared, found, pending, err
}

func (j *Journal) prepareExact(prepared Prepared) error {
	return j.write(func(tx database.WriteTransaction) error {
		if err := requireCheckpointMode(tx, true); err != nil {
			return err
		}
		meta := metaBucket
		nodes := nodesBucket
		if tableErr := requireJournalTables(tx, meta, nodes); tableErr != nil {
			return tableErr
		}
		pendingRecord, pendingRecordErr := journalRecord(tx, meta, pendingKey)
		if pendingRecordErr != nil {
			return pendingRecordErr
		}
		if pendingRecord != nil {
			return ErrConflict
		}
		published, err := decodePublished(tx)
		if err != nil || published != (checkpoint.State{
			Origin: prepared.Candidate.Origin,
			Size:   prepared.Candidate.PreviousSize,
			Root:   prepared.Candidate.PreviousRoot,
		}) {
			return errors.Join(err, ErrConflict)
		}
		state, err := readState(tx)
		if err != nil || state.Size < prepared.Candidate.Size {
			return errors.Join(err, ErrConflict)
		}
		priorRoot, err := hashRange(journalNodeReader(tx), 0, published.Size)
		if err != nil || priorRoot != published.Root {
			return errors.Join(err, ErrCorrupt)
		}
		root, err := hashRange(journalNodeReader(tx), 0, prepared.Candidate.Size)
		if err != nil || root != prepared.Candidate.Root {
			return errors.Join(err, ErrConflict)
		}
		return tx.Set(meta, pendingKey, encodePrepared(prepared))
	})
}

// PrepareFenced claims the exact candidate before its local transaction. A
// concurrent append may extend the log, but the already previewed prefix and
// its Merkle root remain immutable.
func (j *Journal) PrepareFenced(effects effect.Claimer,
	maxBatch uint64,
) (Prepared, bool, effect.Claim, error) {
	if j == nil || !j.checkpointFencedReady.Load() || effects == nil {
		return Prepared{}, false, effect.Claim{}, ErrConflict
	}
	prepared, found, pending, err := j.previewPrepare(maxBatch)
	if err != nil || !found {
		return Prepared{}, false, effect.Claim{}, err
	}
	published, err := j.Published()
	if err != nil || published.Size != prepared.Candidate.PreviousSize ||
		published.Root != prepared.Candidate.PreviousRoot {
		return Prepared{}, false, effect.Claim{}, errors.Join(err, ErrConflict)
	}
	root, err := j.RootAt(prepared.Candidate.Size)
	if err != nil || root != prepared.Candidate.Root {
		return Prepared{}, false, effect.Claim{}, errors.Join(err, ErrConflict)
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
		if resultErr != nil || !bytes.Equal(stored, want) || !pending {
			return Prepared{}, false, claim, ErrConflict
		}
		current, exists, err := j.Pending()
		if err != nil || !exists || current != prepared {
			return Prepared{}, false, claim, errors.Join(err, ErrConflict)
		}
		return prepared, true, claim, nil
	}
	if resultErr == nil {
		if !pending {
			return Prepared{}, false, claim, effect.ErrUnresolved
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
	if pending {
		return Prepared{}, false, claim, effect.ErrUnresolved
	}
	if err := effects.Claim(claim); err != nil {
		return Prepared{}, false, claim, errors.Join(resultErr, err)
	}
	mutationErr := j.prepareExact(prepared)
	current, exists, readErr := j.Pending()
	if readErr != nil || !exists || current != prepared {
		return Prepared{}, false, claim,
			errors.Join(mutationErr, readErr, effect.ErrUnresolved)
	}
	if err := effects.Complete(claim, want); err != nil {
		return Prepared{}, false, claim, err
	}
	return prepared, true, claim, nil
}

// PublishFenced claims a verified cosigned transition before mutating the
// local published head. Only the exact durable head can close uncertainty.
func (j *Journal) PublishFenced(effects effect.Claimer,
	prepared Prepared, reservation guard.Reservation,
	caSignature, mirrorSignature cosign.Signature,
	caPublic, mirrorPublic *mldsa.PublicKey,
) (effect.Claim, error) {
	if j == nil || j.db == nil || !j.checkpointFencedReady.Load() ||
		effects == nil || prepared.Candidate.Origin != j.origin {
		return effect.Claim{}, ErrConflict
	}
	claim, err := PublishClaim(effects.Generation(), prepared,
		reservation, caSignature, mirrorSignature,
		caPublic, mirrorPublic)
	if err != nil {
		return effect.Claim{}, err
	}
	want, err := checkpointResult(prepared, "published")
	if err != nil {
		return claim, err
	}
	stored, complete, resultErr := effects.Result(claim)
	published, readErr := j.Published()
	pending, hasPending, pendingErr := j.Pending()
	if readErr != nil || pendingErr != nil {
		return claim, errors.Join(readErr, pendingErr)
	}
	root, rootErr := j.RootAt(prepared.Candidate.Size)
	if rootErr != nil || root != prepared.Candidate.Root {
		return claim, ErrCorrupt
	}
	committed := published == prepared.Candidate.State && !hasPending
	if complete {
		if resultErr != nil || !bytes.Equal(stored, want) || !committed {
			return claim, ErrConflict
		}
		return claim, nil
	}
	if resultErr == nil {
		if !committed {
			return claim, effect.ErrUnresolved
		}
		return claim, effects.Complete(claim, want)
	}
	if !hasPending || pending != prepared ||
		published.Size != prepared.Candidate.PreviousSize ||
		published.Root != prepared.Candidate.PreviousRoot {
		return claim, ErrConflict
	}
	if err := effects.Claim(claim); err != nil {
		return claim, errors.Join(resultErr, err)
	}
	mutationErr := j.publish(true, prepared, reservation,
		caSignature, mirrorSignature, caPublic, mirrorPublic)
	published, readErr = j.Published()
	_, hasPending, pendingErr = j.Pending()
	if readErr != nil || pendingErr != nil ||
		published != prepared.Candidate.State || hasPending {
		return claim, errors.Join(mutationErr, readErr,
			pendingErr, effect.ErrUnresolved)
	}
	if err := effects.Complete(claim, want); err != nil {
		return claim, err
	}
	return claim, nil
}
