// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func (j *NoSQLJournal) publishExact(prepared Prepared, receipt []byte) error {
	if j == nil || j.db == nil || !validPrepared(prepared) ||
		prepared.Candidate.Origin != j.origin {
		return ErrConflict
	}
	pending, found, err := j.Pending()
	if err != nil || !found || pending != prepared {
		return errors.Join(err, ErrConflict)
	}
	published, err := j.Published()
	if err != nil || published.Size != prepared.Candidate.PreviousSize ||
		published.Root != prepared.Candidate.PreviousRoot {
		return ErrConflict
	}
	root, err := j.RootAt(prepared.Candidate.Size)
	if err != nil || root != prepared.Candidate.Root {
		return ErrConflict
	}
	intervalKey := noSQLIndexKey('v', prepared.Candidate.Size)
	var previous [8]byte
	binary.BigEndian.PutUint64(previous[:],
		prepared.Candidate.PreviousSize)
	tx := new(database.Tx)
	tx.Cmp(noSQLJournalTable, noSQLPublishedKey,
		encodeNoSQLPublished(published))
	tx.Cmp(noSQLJournalTable, noSQLPendingKey,
		encodePrepared(prepared))
	tx.Cmp(noSQLJournalTable, intervalKey, nil)
	tx.Set(noSQLJournalTable, noSQLPublishedKey,
		encodeNoSQLPublished(prepared.Candidate.State))
	tx.Set(noSQLJournalTable, publishedCheckpointKey, receipt)
	tx.Del(noSQLJournalTable, noSQLPendingKey)
	tx.Set(noSQLJournalTable, intervalKey, previous[:])
	return j.db.Update(tx)
}

func (j *NoSQLJournal) publishedExactly(prepared Prepared) (bool, error) {
	published, err := j.Published()
	if err != nil {
		return false, err
	}
	if published != prepared.Candidate.State {
		return false, nil
	}
	if _, _, err := j.Pending(); err != nil {
		return false, err
	}
	start, end, err := j.PublicationInterval(prepared.Candidate.Size - 1)
	if err != nil || start != prepared.Candidate.PreviousSize ||
		end != prepared.Candidate.Size {
		return false, errors.Join(err, ErrCorrupt)
	}
	state, _, found, err := j.PublishedCheckpoint()
	if err != nil || !found || state != published {
		return false, errors.Join(err, ErrCorrupt)
	}
	return true, nil
}

// Publish commits the exact fully cosigned local candidate. Its database
// transaction is the publication boundary for an embedded authority.
func (j *NoSQLJournal) Publish(prepared Prepared,
	reservation guard.Reservation,
	caSignature, mirrorSignature cosign.Signature,
	caPublic, mirrorPublic *mldsa.PublicKey,
) error {
	if j == nil || j.db == nil || j.fenced ||
		caPublic == nil || mirrorPublic == nil ||
		bytes.Equal(caPublic.Bytes(), mirrorPublic.Bytes()) ||
		!reservation.Confirmed || reservation.ID != prepared.ID ||
		reservation.Candidate != prepared.Candidate ||
		caSignature.Name == mirrorSignature.Name ||
		cosign.Verify(caPublic, caSignature, j.origin, 0,
			prepared.Candidate.Size, prepared.Candidate.Root) != nil ||
		cosign.Verify(mirrorPublic, mirrorSignature, j.origin, 0,
			prepared.Candidate.Size, prepared.Candidate.Root) != nil {
		return ErrConflict
	}
	receipt, err := encodePublishedCheckpoint(prepared, caSignature, mirrorSignature, caPublic, mirrorPublic)
	if err != nil {
		return err
	}
	mutationErr := j.publishExact(prepared, receipt)
	if mutationErr == nil {
		return nil
	}
	committed, readErr := j.publishedExactly(prepared)
	if readErr == nil && committed {
		return nil
	}
	if readErr == nil && errors.Is(mutationErr, database.ErrCompareFailed) {
		return ErrConflict
	}
	return errors.Join(mutationErr, readErr, ErrUncertain)
}

// PublishFenced records the exact, verified cosigned candidate locally. Only
// the authority's separate SQL checkpoint confirmation may expose it publicly.
// Retrying the same local CAS after an uncertain result cannot repeat an HSM
// or remote effect.
func (j *NoSQLJournal) PublishFenced(effects effect.Claimer,
	prepared Prepared, reservation guard.Reservation,
	caSignature, mirrorSignature cosign.Signature,
	caPublic, mirrorPublic *mldsa.PublicKey,
) (effect.Claim, error) {
	if j == nil || j.db == nil || !j.fenced ||
		nilNoSQLDependency(effects) ||
		effects.Generation() == 0 ||
		prepared.Candidate.Origin != j.origin {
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
	committed, readErr := j.publishedExactly(prepared)
	if readErr != nil {
		return claim, readErr
	}
	if complete {
		if resultErr != nil || !bytes.Equal(stored, want) ||
			!committed {
			return claim, ErrConflict
		}
		return claim, nil
	}
	if committed {
		if resultErr != nil {
			return claim, ErrConflict
		}
		return claim, effects.Complete(claim, want)
	}
	pending, found, err := j.Pending()
	if err != nil || !found || pending != prepared {
		return claim, errors.Join(err, ErrConflict)
	}
	published, err := j.Published()
	if err != nil || published.Size != prepared.Candidate.PreviousSize ||
		published.Root != prepared.Candidate.PreviousRoot {
		return claim, ErrConflict
	}
	if resultErr != nil {
		if err := effects.Claim(claim); err != nil {
			return claim, errors.Join(resultErr, err)
		}
	}
	receipt, err := encodePublishedCheckpoint(prepared, caSignature, mirrorSignature, caPublic, mirrorPublic)
	if err != nil {
		return claim, err
	}
	mutationErr := j.publishExact(prepared, receipt)
	committed, readErr = j.publishedExactly(prepared)
	if readErr != nil || !committed {
		return claim, errors.Join(mutationErr, readErr,
			effect.ErrUnresolved)
	}
	if err := effects.Complete(claim, want); err != nil {
		return claim, err
	}
	return claim, nil
}
