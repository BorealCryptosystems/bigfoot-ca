// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

type completedEffectReader interface {
	CompletedEffect([32]byte) (effect.Claim, []byte, error)
}

// ReadCompletedCertificateFenced returns only the stored DER with an exact
// completed SQL effect. It never creates a new signing or persistence effect.
func (j *NoSQLJournal) ReadCompletedCertificateFenced(effects effect.Claimer,
	requestID [32]byte, serial uint64, maxBytes int,
) ([]byte, effect.Claim, bool, error) {
	if j == nil || j.db == nil || !j.fenced ||
		nilNoSQLDependency(effects) ||
		effects.Generation() == 0 {
		return nil, effect.Claim{}, false, effect.ErrInvalid
	}
	reader, ok := effects.(completedEffectReader)
	if !ok {
		return nil, effect.Claim{}, false, effect.ErrInvalid
	}
	der, found, err := j.CompletedCertificate(requestID, maxBytes)
	if err != nil || !found {
		return nil, effect.Claim{}, found, err
	}
	matches, err := j.MatchesCompletedCertificate(serial, der)
	if err != nil || !matches {
		return nil, effect.Claim{}, false, errors.Join(err, ErrConflict)
	}
	claim, expected, err := saveCompletedClaim(effects.Generation(),
		requestID, serial, der)
	if err != nil {
		return nil, effect.Claim{}, false, err
	}
	want, err := json.Marshal(expected)
	if err != nil {
		return nil, effect.Claim{}, false, err
	}
	historical, result, err := reader.CompletedEffect(claim.ID)
	if err != nil || historical.ID != claim.ID ||
		historical.Kind != claim.Kind ||
		historical.Digest != claim.Digest ||
		!bytes.Equal(result, want) {
		return nil, effect.Claim{}, false,
			errors.Join(err, effect.ErrUnresolved)
	}
	return der, historical, true, nil
}

// SaveCompletedCertificateFenced binds one validated DER to its request and
// serial after reserving the one-shot SQL effect. An uncertain write is
// reconciled from exact durable rows before the effect is completed.
func (j *NoSQLJournal) SaveCompletedCertificateFenced(effects effect.Claimer,
	requestID [32]byte, serial uint64, der []byte,
	maxBytes int,
) ([]byte, effect.Claim, error) {
	if j == nil || j.db == nil || nilNoSQLDependency(effects) ||
		maxBytes <= 0 || len(der) == 0 || len(der) > maxBytes {
		return nil, effect.Claim{}, ErrLimit
	}
	claim, result, err := saveCompletedClaim(effects.Generation(),
		requestID, serial, der)
	if err != nil {
		return nil, effect.Claim{}, err
	}
	want, err := json.Marshal(result)
	if err != nil {
		return nil, claim, err
	}
	reader, ok := effects.(completedEffectReader)
	if !ok {
		return nil, claim, effect.ErrInvalid
	}
	historical, historicalWire, historicalErr := reader.CompletedEffect(claim.ID)
	stored, complete, resultErr := effects.Result(claim)
	local, found, localErr := j.CompletedCertificate(requestID, maxBytes)
	if localErr != nil {
		return nil, claim, localErr
	}
	if found {
		matches, err := j.MatchesCompletedCertificate(serial, der)
		if err != nil || !matches || !bytes.Equal(local, der) {
			return nil, claim, errors.Join(err, ErrConflict)
		}
	}
	if historicalErr == nil {
		if historical.ID != claim.ID || historical.Kind != claim.Kind ||
			historical.Digest != claim.Digest || !found ||
			!bytes.Equal(historicalWire, want) {
			return nil, claim, ErrConflict
		}
		return local, historical, nil
	}
	if complete {
		if resultErr != nil || !found || !bytes.Equal(stored, want) {
			return nil, claim, ErrConflict
		}
		return local, claim, nil
	}
	if resultErr == nil {
		if !found {
			return nil, claim, effect.ErrUnresolved
		}
		if err := effects.Complete(claim, want); err != nil {
			return nil, claim, err
		}
		return local, claim, nil
	}
	if found {
		return nil, claim, effect.ErrUnresolved
	}
	if err := effects.Claim(claim); err != nil {
		return nil, claim, errors.Join(resultErr, err)
	}
	_, saveErr := j.saveNoSQLCompleted(requestID,
		serial, der, maxBytes)
	local, found, localErr = j.CompletedCertificate(requestID, maxBytes)
	if localErr != nil || !found || !bytes.Equal(local, der) {
		return nil, claim, errors.Join(saveErr, localErr,
			effect.ErrUnresolved)
	}
	matches, err := j.MatchesCompletedCertificate(serial, der)
	if err != nil || !matches {
		return nil, claim, errors.Join(err, ErrConflict)
	}
	if err := effects.Complete(claim, want); err != nil {
		return nil, claim, err
	}
	return local, claim, nil
}
