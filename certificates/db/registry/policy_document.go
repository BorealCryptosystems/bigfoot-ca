// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

// PolicyDocumentDigest binds the bounded policy document to a prepared
// proposal. The trusted authority validates the typed contents. This function
// checks only the encoding envelope; it does not authorize any operation.
func PolicyDocumentDigest(raw []byte) (Digest, error) {
	if len(raw) == 0 || len(raw) > MaxRevisionBytes || raw[0] != '{' || !json.Valid(raw) {
		return Digest{}, ErrInvalid
	}
	return sha256.Sum256(append([]byte("issuer-policies/v1\x00"), raw...)), nil
}

// StorePolicyDocument preserves the exact, immutable policy contents before
// activating the proposal. It neither activates a revision nor grants rights.
// Only locally validated policy documents belong here, never credentials.
// Repeating a completed write is harmless. On an uncertain write, reload the
// document before deciding whether the runtime may proceed.
func (s *Store) StorePolicyDocument(candidate Digest, raw []byte) error {
	if s == nil || len(raw) == 0 || len(raw) > MaxRevisionBytes {
		return ErrInvalid
	}
	raw = bytes.Clone(raw)
	digest, err := PolicyDocumentDigest(raw)
	if err != nil {
		return err
	}
	return s.run(true, func(tx transaction) error {
		p, err := s.proposal(tx, candidate)
		if err != nil {
			return err
		}
		if p.Policy != digest {
			return ErrConflict
		}
		return immutableBytes(tx, s.config.index("policy-document", digest[:]), raw)
	})
}

// LoadPolicyDocument returns a private copy checked against the immutable
// proposal. Historical policy is evidence, never a substitute for the current
// policy. Missing or damaged evidence must suspend the dependent operation.
func (s *Store) LoadPolicyDocument(candidate Digest) ([]byte, error) {
	if s == nil {
		return nil, ErrInvalid
	}
	var result []byte
	err := s.run(false, func(tx transaction) error {
		p, err := s.proposal(tx, candidate)
		if err != nil {
			return err
		}
		raw, err := tx.get(s.config.index("policy-document", p.Policy[:]))
		if err != nil {
			return err
		}
		digest, err := PolicyDocumentDigest(raw)
		if err != nil || digest != p.Policy {
			return ErrStore
		}
		result = bytes.Clone(raw)
		return nil
	})
	return result, err
}
