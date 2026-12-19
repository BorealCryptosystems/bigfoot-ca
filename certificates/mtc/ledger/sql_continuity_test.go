// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/json"
	"math"
	"testing"
)

func TestSQLContinuityWireValidatesCurrentState(t *testing.T) {
	initial := InitialSQLContinuity()
	wire, err := SQLContinuityWire(initial)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SQLContinuityState
	if err := json.Unmarshal(wire, &decoded); err != nil || decoded != initial {
		t.Fatalf("initial continuity round trip: %+v, %v", decoded, err)
	}
	for _, invalid := range []SQLContinuityState{
		{},
		{Version: 2, CRLNumber: -2},
		{Version: 2, CRLNumber: -1, Sequence: math.MaxUint64},
		{Version: 2, CRLNumber: -1, OwnerGeneration: math.MaxUint64},
		{Version: 2, CRLNumber: -1, CRLDigest: [32]byte{1}},
		{Version: 2, CRLNumber: -1, CRLRevocationDigest: [32]byte{1}},
	} {
		if _, err := SQLContinuityWire(invalid); err == nil {
			t.Fatalf("invalid SQL continuity state was encoded: %+v", invalid)
		}
	}
}
