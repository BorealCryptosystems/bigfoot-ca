// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/json"
	"math"
)

// SQLContinuityState is one authority SQL row updated atomically with an
// owner transition, revocation or CRL. CRLNumber -1 means no CRL exists.
type SQLContinuityState struct {
	Version             int      `json:"version"`
	Sequence            uint64   `json:"sequence"`
	OwnerGeneration     uint64   `json:"ownerGeneration"`
	RevocationDigest    [32]byte `json:"revocationDigest"`
	CRLNumber           int64    `json:"crlNumber"`
	CRLDigest           [32]byte `json:"crlDigest"`
	CRLRevocationDigest [32]byte `json:"crlRevocationDigest"`
}

// InitialSQLContinuity is published only by the offline authority initializer.
func InitialSQLContinuity() SQLContinuityState {
	return SQLContinuityState{Version: 2, CRLNumber: -1}
}

// SQLContinuityWire validates and encodes the exact SQL comparison value.
func SQLContinuityWire(state SQLContinuityState) ([]byte, error) {
	if state.Version != 2 || state.CRLNumber < -1 ||
		state.Sequence == math.MaxUint64 ||
		state.OwnerGeneration == math.MaxUint64 ||
		state.CRLNumber == -1 &&
			(state.CRLDigest != [32]byte{} ||
				state.CRLRevocationDigest != [32]byte{}) {
		return nil, ErrCorrupt
	}
	return json.Marshal(state)
}
