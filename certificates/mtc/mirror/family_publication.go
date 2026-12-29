// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql/database"
)

// FamilyPublication borrows an existing journal for authenticated publication.
// It has no signer, cannot append, and never initializes a future journal.
// The family remains the physical owner of both independent stores.
type FamilyPublication struct {
	*FamilyReader
	log *FamilyLog
}

// Publication selects a v2 journal for the private publication service.
func (l *FamilyLog) Publication() (*FamilyPublication, error) {
	if l == nil || l.family == nil || !l.family.fenced {
		return nil, ErrReplica
	}
	reader, err := l.family.Reader(l.number)
	if err != nil {
		return nil, err
	}
	return &FamilyPublication{FamilyReader: reader, log: l}, nil
}

func (p *FamilyPublication) FencedProtocol() (bool, error) {
	return p.log.family.FencedProtocol()
}

// PublicCheckpointNote returns the durable issuance note without refreshing it.
func (p *FamilyPublication) PublicCheckpointNote() ([]byte, bool, error) {
	note, err := p.CheckpointNote()
	return note, false, err
}

func (p *FamilyPublication) HasEntry(index uint64) bool {
	return p.replica.HasEntry(index)
}

func (p *FamilyPublication) VerifyPublicCandidate(candidate checkpoint.Candidate) error {
	return p.replica.VerifyPublicCandidate(candidate)
}

func (p *FamilyPublication) PublicSnapshot() (effect.PublicSnapshot, bool, error) {
	return p.replica.PublicSnapshot()
}

func (p *FamilyPublication) LookupEffect(id [32]byte) (effect.Result, bool, error) {
	return p.log.LookupEffect(id)
}

// StorePublicSnapshotFenced persists the exact receipt without activating it.
// A request-local replica can write this receipt but holds no private signer.
func (p *FamilyPublication) StorePublicSnapshotFenced(snapshot effect.PublicSnapshot) (effect.PublicSnapshot, []byte, error) {
	f := p.log.family
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := p.log.readReplica()
	if err != nil || r == nil {
		return effect.PublicSnapshot{}, nil, errors.Join(ErrReplica, err)
	}
	r.readOnly = false
	return r.StorePublicSnapshotFenced(snapshot)
}

// CommitPublicPrefix persists a prefix after the authenticated service has
// verified the CA's completed receipt and, when applicable, refresh receipts.
// This trusted SDK boundary performs no network call or signature. It checks
// both note signatures and the independent log again, then rejects regression
// against the durable prefix in the same write transaction. Anonymous readers
// cannot call this method through their read-only FamilyReader.
func (p *FamilyPublication) CommitPublicPrefix(ctx context.Context, proof effect.PublicCheckpointProof, result []byte, next PublicPrefix) error {
	if p == nil || p.log == nil || ctx == nil {
		return ErrReplica
	}
	encoded, err := encodePublicPrefix(next.Note, next.Refreshed, next.PromotedAt)
	if err != nil {
		return err
	}
	checked, err := p.decodePublicPrefix(encoded)
	if err != nil || checked.State != next.State || checked.PromotedAt.After(time.Now()) {
		return errors.Join(ErrReplica, err)
	}
	stored, found, err := p.PublicSnapshot()
	if err != nil || !found || stored.Proof != proof || checked.State != proof.Candidate.State {
		return errors.Join(effect.ErrConflict, err)
	}
	if !checked.Refreshed {
		if !bytes.Equal(checked.Note, stored.Note) || !checked.PromotedAt.Equal(stored.PromotedAt) {
			return effect.ErrConflict
		}
	} else if !checked.PromotedAt.Equal(minTime(checked.CATime, checked.MirrorTime)) {
		return effect.ErrConflict
	}
	wire, err := stored.Marshal()
	if err != nil {
		return err
	}
	expectedResult, err := effect.PublicSnapshotResult(wire)
	if err != nil || !bytes.Equal(result, expectedResult) {
		return effect.ErrConflict
	}
	f := p.log.family
	f.publicMu.Lock()
	defer f.publicMu.Unlock()
	previous, found, err := p.PublicPrefix()
	if err != nil {
		return err
	}
	var expected []byte
	if found {
		expected, err = encodePublicPrefix(previous.Note, previous.Refreshed, previous.PromotedAt)
		if err != nil {
			return err
		}
		if checked.State.Size < previous.State.Size || checked.State.Size == previous.State.Size && checked.State != previous.State {
			return effect.ErrConflict
		}
		if checked.State == previous.State {
			if previous.Refreshed && !checked.Refreshed {
				return nil
			}
			if checked.CATime.Before(previous.CATime) || checked.MirrorTime.Before(previous.MirrorTime) {
				return effect.ErrConflict
			}
			if bytes.Equal(checked.Note, previous.Note) {
				return nil
			}
		}
	}
	return f.state.Modify(ctx, mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		if _, err := f.readCurrent(tx); err != nil {
			return err
		}
		return f.scope(f.state, tx, tx, p.log.number, mirrorFamilyTables(), func(read database.ReadTransaction, write database.WriteTransaction) error {
			prior, err := mirrorRecord(read, metaBucket, familyPublicPrefixKey)
			if err != nil {
				return err
			}
			if !bytes.Equal(prior, expected) {
				return effect.ErrConflict
			}
			return write.Set(metaBucket, familyPublicPrefixKey, encoded)
		})
	})
}

func minTime(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}
