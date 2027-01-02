// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
)

const policyDomain = "issuer-policies/v1\x00"

// PolicyValueDigest hashes a locally validated policy value using its
// canonical v1 encoding without materializing a second serialized document.
// Incoming bytes require PolicyDocumentDigest and typed validation instead.
func PolicyValueDigest(value any) (Digest, error) {
	return hashJSON(policyDomain, value)
}

// PolicyDocumentDigest binds the exact policy document to a prepared
// proposal. The trusted authority validates the typed contents. This function
// checks only the encoding envelope; it does not authorize any operation.
func PolicyDocumentDigest(raw []byte) (Digest, error) {
	if len(raw) == 0 || raw[0] != '{' || !json.Valid(raw) {
		return Digest{}, ErrInvalid
	}
	h := sha256.New()
	h.Write([]byte(policyDomain))
	h.Write(raw)
	return Digest(h.Sum(nil)), nil
}

// StorePolicyDocument preserves the exact, immutable policy contents before
// activating the proposal. It neither activates a revision nor grants rights.
// Only locally validated policy documents belong here, never credentials.
// Repeating a completed write is harmless. On an uncertain write, reload the
// document before deciding whether the runtime may proceed.
func (s *Store) StorePolicyDocument(candidate Digest, raw []byte) error {
	if s == nil || len(raw) == 0 {
		return ErrInvalid
	}
	digest, err := PolicyDocumentDigest(raw)
	if err != nil {
		return err
	}
	obj, err := s.stageBytes(context.Background(), raw)
	if err != nil {
		return err
	}
	err = s.run(true, func(tx transaction) error {
		p, err := s.proposal(tx, candidate)
		if err != nil {
			return err
		}
		if p.Policy != digest {
			return ErrConflict
		}
		return obj.publish(tx, s.config.index("policy-document", digest[:]))
	})
	return obj.finish(err)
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
		raw, err := objectBytes(tx, s.config.index("policy-document", p.Policy[:]))
		if err != nil {
			return err
		}
		digest, err := PolicyDocumentDigest(raw)
		if err != nil || digest != p.Policy {
			return ErrStore
		}
		result = raw
		return nil
	})
	return result, err
}
