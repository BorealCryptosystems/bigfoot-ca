// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

// LookupEffect observes only this journal's receipt. Future selection does not
// initialize a log, consume an effect, or advance the family's catalog.
func (l *FamilyLog) LookupEffect(id [32]byte) (effect.Result, bool, error) {
	if l == nil || l.family == nil || !l.family.fenced {
		return effect.Result{}, false, ErrReplica
	}
	var result effect.Result
	var found bool
	f := l.family
	err := f.state.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		if _, err := f.readCurrent(tx); err != nil {
			return err
		}
		var err error
		result, found, err = effect.LookupFamilyTransaction(tx, l.number, id)
		return err
	})
	return result, found, err
}

// ApplyFenced uses the common owner generation before creating the next log.
// A prior receipt is only observed; an uncertain append never authorizes a
// second append or signature. The family owns the existing mutation mutex.
func (l *FamilyLog) ApplyFenced(claim effect.Claim, candidate checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, caSignature cosign.Signature,
) ([]byte, error) {
	if err := l.validateApplyInput(candidate, records, caSignature); err != nil {
		return nil, err
	}
	if !l.family.fenced || claim.Kind != ApplyEffectKind {
		return nil, ErrReplica
	}
	digest, err := ApplyDigest(candidate, records, proof, caSignature)
	if err != nil || claim.Digest != digest {
		return nil, ErrReplica
	}
	f := l.family
	f.mu.Lock()
	defer f.mu.Unlock()
	prior, found, err := l.LookupEffect(claim.ID)
	if err != nil {
		return nil, err
	}
	if found {
		if prior.Claim != claim {
			return nil, effect.ErrConflict
		}
		if prior.Complete {
			return prior.Bytes, nil
		}
		r, err := l.readReplica()
		if err != nil || r == nil {
			return nil, errors.Join(effect.ErrUnresolved, err)
		}
		// Only a complete, already durable checkpoint can settle this reply.
		// No advance or signature occurs along the observation branch.
		r.readOnly = false
		return r.finishFencedApply(claim, candidate, records, proof, caSignature, prior, false)
	}
	current, err := l.prepareApply(candidate, records, proof)
	if err != nil {
		return nil, err
	}
	var first bool
	err = f.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		actual, err := f.readCurrent(tx)
		if err != nil || actual != current {
			return errors.Join(ErrReplica, err)
		}
		prior, first, err = effect.BeginFamilyTransaction(tx, l.number, claim)
		return err
	})
	if err != nil {
		return nil, err
	}
	if !first {
		return nil, effect.ErrUnresolved
	}
	r, err := l.applyTarget(current)
	if err != nil {
		return nil, err
	}
	return r.finishFencedApply(claim, candidate, records, proof, caSignature, prior, true)
}

// SignSubtreeFenced retains the existing effect protocol for an exact journal.
// A closed log may finish a landmark only with its still-configured signer.
func (l *FamilyLog) SignSubtreeFenced(claim effect.Claim, reference checkpoint.State,
	signature cosign.Signature, start, end uint64, hash merkle.Hash, proof []merkle.Hash,
) ([]byte, error) {
	if l == nil || l.family == nil || !l.family.fenced {
		return nil, ErrReplica
	}
	f := l.family
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.openReplica(l.number, true)
	if err != nil {
		return nil, err
	}
	return r.SignSubtreeFenced(claim, reference, signature, start, end, hash, proof)
}

// VerifyPublicCandidate validates roots against this journal's independent
// mirror history. It never promotes a prefix or changes trust configuration.
func (l *FamilyLog) VerifyPublicCandidate(candidate checkpoint.Candidate) error {
	r, err := l.readReplica()
	if err != nil || r == nil {
		return errors.Join(ErrReplica, err)
	}
	return r.VerifyPublicCandidate(candidate)
}

// PublicSnapshot observes a journal's existing v2 publication receipt only.
// It neither activates the public prefix nor allocates a future journal.
func (l *FamilyLog) PublicSnapshot() (effect.PublicSnapshot, bool, error) {
	r, err := l.readReplica()
	if err != nil || r == nil {
		return effect.PublicSnapshot{}, false, err
	}
	return r.PublicSnapshot()
}

// RefreshPublicCheckpoint uses the current journal and its configured signer.
// The original issuance signatures and closed logs are never overwritten.
func (l *FamilyLog) RefreshPublicCheckpoint(refresh effect.PublicRefresh, claim effect.Claim, ca cosign.Signature) ([]byte, error) {
	if l == nil || l.family == nil || !l.family.fenced {
		return nil, ErrReplica
	}
	f := l.family
	f.mu.Lock()
	defer f.mu.Unlock()
	current, err := f.current()
	if err != nil || current != l.number {
		return nil, errors.Join(ErrReplica, err)
	}
	r, err := f.writer(l.number)
	if err != nil {
		return nil, err
	}
	return r.RefreshPublicCheckpoint(refresh, claim, ca)
}
