// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

func (d generationDomain) validateMarkers(raw generationRaw, allowEmpty bool) error {
	if allowEmpty && raw[generationIdentityField] == nil && raw[generationRoleField] == nil && raw[generationFormatField] == nil {
		return nil
	}
	if !bytes.Equal(raw[generationFormatField], []byte{generationSecurityFormat}) {
		return ErrGenerationFormat
	}
	if allowEmpty || !bytes.Equal(raw[generationIdentityField], d.identity[:]) ||
		!bytes.Equal(raw[generationRoleField], []byte{byte(d.role)}) {
		return ErrState
	}
	return nil
}

// decodeComplete checks record integrity and ownership, not the cryptographic
// validation of the policy's subtrees. That assurance belongs to preparation.
func (d generationDomain) decodeComplete(raw generationRaw) (generationSecurity, Snapshot, error) {
	limits, err := d.valueLimits()
	if err != nil {
		return generationSecurity{}, Snapshot{}, err
	}
	for i, value := range raw {
		if len(value) == 0 || len(value) > limits[i] {
			return generationSecurity{}, Snapshot{}, ErrState
		}
	}
	if err := d.validateMarkers(raw, false); err != nil {
		return generationSecurity{}, Snapshot{}, err
	}
	security, err := decodeGenerationSecurityShape(raw[generationSecurityField])
	if err != nil || security.Identity != d.identity {
		return generationSecurity{}, Snapshot{}, errors.Join(ErrState, err)
	}
	wire := raw[generationPolicyField]
	if len(wire) < 40 || d.role == generationAnchor && len(wire) != 40 ||
		d.role == generationConfiguration && len(wire) == 40 {
		return generationSecurity{}, Snapshot{}, ErrState
	}
	policy := Snapshot{Version: binary.BigEndian.Uint64(wire[:8])}
	copy(policy.Digest[:], wire[8:40])
	if policy.Version != security.Version || policy.Digest != security.Digest {
		return generationSecurity{}, Snapshot{}, ErrState
	}
	if d.role == generationConfiguration {
		policy.Payload = bytes.Clone(wire[40:])
		if sha256.Sum256(policy.Payload) != policy.Digest {
			return generationSecurity{}, Snapshot{}, ErrState
		}
	}
	return security, policy, nil
}

func (d generationDomain) encodeComplete(security generationSecurity, payload []byte) (generationRaw, error) {
	var raw generationRaw
	if security.Identity != d.identity || len(payload) == 0 || len(payload) > d.maxPolicy || sha256.Sum256(payload) != security.Digest {
		return raw, ErrState
	}
	encoded, err := encodeGenerationSecurity(security, d.limits)
	if err != nil {
		return raw, err
	}
	policy, err := encodeRecord(Snapshot{Version: security.Version, Digest: security.Digest, Payload: payload}, d.role == generationConfiguration)
	if err != nil {
		return raw, err
	}
	raw[generationIdentityField] = bytes.Clone(d.identity[:])
	raw[generationRoleField] = []byte{byte(d.role)}
	raw[generationFormatField] = []byte{generationSecurityFormat}
	raw[generationPolicyField] = policy
	raw[generationSecurityField] = encoded
	return raw, nil
}
