// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import "bytes"

// CheckpointTrust selects an approved CA/mirror pair for the private C2SP
// protocol. Both signatures are required by that protocol. The pair must also
// satisfy every required signer and the complete generic policy quorum.
// Other trusted mirrors are not selected implicitly. The returned trust is a
// verification input, not evidence that a checkpoint or mirror was verified.
func (policy GenericTrust) CheckpointTrust(mirrorID []byte) (Trust, error) {
	if policy.Validate() != nil || policy.MinimumValid > 2 ||
		bytes.Equal(mirrorID, policy.Certificate.CAID) {
		return Trust{}, ErrCertificate
	}
	trust := policy.Certificate
	for _, signer := range policy.Cosigners {
		selected := bytes.Equal(signer.ID, mirrorID)
		isCA := bytes.Equal(signer.ID, trust.CAID)
		if signer.Required && !selected && !isCA {
			return Trust{}, ErrCertificate
		}
		if selected {
			trust.MirrorID = bytes.Clone(signer.ID)
			trust.MirrorPublic = signer.Public
		}
	}
	if trust.Validate() != nil {
		return Trust{}, ErrCertificate
	}
	return trust, nil
}
