// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"encoding/json"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const ReserveEffectKind byte = 1
const ConfirmEffectKind byte = 2

type fencedReserveInput struct {
	ID        [32]byte
	Candidate checkpoint.Candidate
	Proof     []merkle.Hash
}

type fencedConfirmInput struct {
	ID [32]byte
}

type fencedResponse struct {
	Version     int
	Claim       effect.Claim
	Found       bool
	Reservation Reservation
}

func ReserveDigest(id [32]byte, candidate checkpoint.Candidate,
	proof []merkle.Hash,
) ([32]byte, error) {
	return effect.PayloadDigest(ReserveEffectKind, fencedReserveInput{
		ID: id, Candidate: candidate, Proof: proof,
	})
}

func ConfirmDigest(id [32]byte) ([32]byte, error) {
	return effect.PayloadDigest(ConfirmEffectKind, fencedConfirmInput{ID: id})
}

func (s *Store) beginFenced(claim effect.Claim) (effect.Result, bool, error) {
	if s != nil && s.family != nil {
		return s.beginFamilyFenced(claim)
	}
	var result effect.Result
	var first bool
	err := s.write(func(tx database.WriteTransaction) error {
		if err := checkGuardMode(tx, true); err != nil {
			return err
		}
		var err error
		result, first, err = effect.BeginTransaction(tx, claim)
		return err
	})
	return result, first, err
}

func (s *Store) completeFenced(claim effect.Claim, result []byte) error {
	if s != nil && s.family != nil {
		return s.familyEffectWrite(func(tx database.WriteTransaction) error {
			return effect.CompleteFamilyTransaction(tx, s.number, claim, result)
		})
	}
	return s.write(func(tx database.WriteTransaction) error {
		if err := checkGuardMode(tx, true); err != nil {
			return err
		}
		return effect.CompleteTransaction(tx, claim, result)
	})
}

// LookupEffect returns the exact persisted response. A pending result must
// remain under reconciliation; it never authorizes a second effect.
func (s *Store) LookupEffect(id [32]byte) (effect.Result, bool, error) {
	if s == nil || s.db == nil {
		return effect.Result{}, false, checkpoint.ErrInvalid
	}
	if s.family != nil {
		return s.lookupFamilyEffect(id)
	}
	var result effect.Result
	var found bool
	err := s.read(func(tx database.ReadTransaction) error {
		var err error
		result, found, err = effect.LookupTransaction(tx, id)
		return err
	})
	return result, found, err
}

// ReserveFenced records the effect identity before touching the reservation.
// An interrupted reservation is recovered only from the exact durable guard
// record; absence of that record leaves the claim unresolved.
func (s *Store) ReserveFenced(claim effect.Claim, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
) ([]byte, error) {
	if s == nil || s.db == nil || claim.Kind != ReserveEffectKind ||
		id == [32]byte{} || candidate.Origin != s.origin ||
		candidate.Validate() != nil {
		return nil, checkpoint.ErrInvalid
	}
	digest, err := ReserveDigest(id, candidate, proof)
	if err != nil || claim.Digest != digest {
		return nil, checkpoint.ErrInvalid
	}
	prior, first, err := s.beginFenced(claim)
	if err != nil {
		return nil, err
	}
	if prior.Complete {
		return prior.Bytes, nil
	}
	var reservation Reservation
	if first {
		reservation, err = s.reserve(id, candidate, proof, true)
	} else {
		var found bool
		reservation, found, err = s.Lookup(id)
		if err == nil && !found {
			return nil, effect.ErrUnresolved
		}
	}
	if err != nil {
		return nil, err
	}
	if reservation.ID != id || reservation.Candidate != candidate {
		return nil, ErrConflict
	}
	response, err := json.Marshal(fencedResponse{
		Version: 2, Claim: claim, Found: true, Reservation: reservation,
	})
	if err != nil {
		return nil, err
	}
	if err := s.completeFenced(claim, response); err != nil {
		return nil, err
	}
	return response, nil
}

// ConfirmFenced records confirmation as a distinct one-shot effect.
func (s *Store) ConfirmFenced(claim effect.Claim, id [32]byte) ([]byte, error) {
	if s == nil || s.db == nil || claim.Kind != ConfirmEffectKind ||
		id == [32]byte{} {
		return nil, checkpoint.ErrInvalid
	}
	digest, err := ConfirmDigest(id)
	if err != nil || claim.Digest != digest {
		return nil, checkpoint.ErrInvalid
	}
	prior, first, err := s.beginFenced(claim)
	if err != nil {
		return nil, err
	}
	if prior.Complete {
		return prior.Bytes, nil
	}
	if first {
		if err := s.confirm(id, true); err != nil {
			return nil, err
		}
	}
	reservation, found, err := s.Lookup(id)
	if err != nil {
		return nil, err
	}
	if !found || !reservation.Confirmed {
		return nil, effect.ErrUnresolved
	}
	response, err := json.Marshal(fencedResponse{
		Version: 2, Claim: claim, Found: true, Reservation: reservation,
	})
	if err != nil {
		return nil, err
	}
	if err := s.completeFenced(claim, response); err != nil {
		return nil, err
	}
	return response, nil
}
