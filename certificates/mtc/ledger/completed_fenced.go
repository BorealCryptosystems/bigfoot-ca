// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

const SaveCompletedEffectKind byte = 12

type saveCompletedInput struct {
	RequestID [32]byte
	Serial    uint64
	DERHash   [32]byte
}

type saveCompletedResult struct {
	Version   int      `json:"version"`
	Status    string   `json:"status"`
	RequestID [32]byte `json:"requestId"`
	Serial    uint64   `json:"serial"`
	DERHash   [32]byte `json:"derHash"`
}

func saveCompletedClaim(generation uint64, requestID [32]byte,
	serial uint64, der []byte,
) (effect.Claim, saveCompletedResult, error) {
	if generation == 0 || requestID == [32]byte{} ||
		serial == 0 || len(der) == 0 {
		return effect.Claim{}, saveCompletedResult{}, effect.ErrInvalid
	}
	result := saveCompletedResult{
		Version: 2, Status: "saved", RequestID: requestID,
		Serial: serial, DERHash: sha256.Sum256(der),
	}
	claim, err := CompletedCertificateClaim(generation, requestID,
		serial, result.DERHash)
	return claim, result, err
}

// CompletedCertificateClaim derives the one-shot persistence identity from
// the hash of an already validated DER. It does not reserve an effect.
func CompletedCertificateClaim(generation uint64, requestID [32]byte,
	serial uint64, derHash [32]byte,
) (effect.Claim, error) {
	if generation == 0 || requestID == [32]byte{} ||
		serial == 0 || derHash == [32]byte{} {
		return effect.Claim{}, effect.ErrInvalid
	}
	digest, err := effect.PayloadDigest(SaveCompletedEffectKind,
		saveCompletedInput{
			RequestID: requestID, Serial: serial,
			DERHash: derHash,
		})
	if err != nil {
		return effect.Claim{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-save-completed-id/v2\x00"))
	_, _ = h.Write(requestID[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return effect.Claim{
		Generation: generation,
		ID:         id,
		Digest:     digest,
		Kind:       SaveCompletedEffectKind,
	}, nil
}

// CompletedCertificateEvidence returns the canonical SQL claim and result
// expected for an already validated DER, without claiming or writing it.
func CompletedCertificateEvidence(generation uint64, requestID [32]byte,
	serial uint64, der []byte,
) (effect.Claim, []byte, error) {
	claim, result, err := saveCompletedClaim(generation, requestID,
		serial, der)
	if err != nil {
		return effect.Claim{}, nil, err
	}
	wire, err := json.Marshal(result)
	if err != nil {
		return effect.Claim{}, nil, err
	}
	return claim, wire, nil
}

// ReadCompletedCertificateFenced returns only a locally stored DER whose
// exact persistence effect is complete in SQL. It never claims, repairs or
// signs; a missing or pending SQL result is not evidence of issuance.
func (j *Journal) ReadCompletedCertificateFenced(effects effect.Claimer,
	requestID [32]byte, serial uint64, maxBytes int,
) ([]byte, effect.Claim, bool, error) {
	if j == nil || !j.checkpointFencedReady.Load() || effects == nil ||
		effects.Generation() == 0 {
		return nil, effect.Claim{}, false, effect.ErrInvalid
	}
	reader, ok := effects.(interface {
		CompletedEffect([32]byte) (effect.Claim, []byte, error)
	})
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

// SaveCompletedCertificateFenced records one verified DER after a pinned SQL
// claim. A prior incomplete claim is repaired only from the exact existing
// bbolt certificate; an absent certificate never causes an automatic retry.
func (j *Journal) SaveCompletedCertificateFenced(effects effect.Claimer,
	requestID [32]byte, serial uint64, der []byte,
	maxBytes int,
) ([]byte, effect.Claim, error) {
	if j == nil || j.db == nil || !j.checkpointFencedReady.Load() ||
		effects == nil || maxBytes <= 0 || len(der) == 0 ||
		len(der) > maxBytes {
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
	reader, ok := effects.(interface {
		CompletedEffect([32]byte) (effect.Claim, []byte, error)
	})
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
			return nil, claim, ErrConflict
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
	_, saveErr := j.saveCompletedCertificate(true, requestID,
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
