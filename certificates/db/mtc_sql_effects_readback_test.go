// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
)

func TestCompletedMTCSQLEffectReadbackWithConcurrentClaim(t *testing.T) {
	claim := effect.Claim{
		Generation: 1,
		ID:         [32]byte{1},
		Digest:     [32]byte{2},
		Kind:       guard.ReserveEffectKind,
	}
	other := claim
	other.ID = [32]byte{3}
	completedWire, err := marshalMTCSQLEffect(mtcSQLEffectRecord{
		Version: 2,
		Claim:   claim,
		Phase:   "complete",
		Result:  []byte{4},
	})
	if err != nil {
		t.Fatal(err)
	}
	activeWire := func(value effect.Claim) []byte {
		t.Helper()
		wire, err := marshalMTCSQLEffect(mtcSQLActiveEffect{
			Version: 2,
			Claim:   value,
		})
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	for _, test := range []struct {
		name        string
		active      []byte
		result      []byte
		wantDone    bool
		wantFailure bool
	}{
		{name: "no active effect", result: completedWire, wantDone: true},
		{name: "next claim active", active: activeWire(other),
			result: completedWire, wantDone: true},
		{name: "same claim still active", active: activeWire(claim),
			result: completedWire, wantFailure: true},
		{name: "empty active marker", active: []byte{},
			result: completedWire, wantFailure: true},
		{name: "malformed active marker", active: []byte("{}"),
			result: completedWire, wantFailure: true},
		{name: "different result", active: activeWire(other),
			result: []byte("different")},
	} {
		t.Run(test.name, func(t *testing.T) {
			complete, err := completedMTCSQLEffectReadback(claim,
				test.active, test.result, completedWire)
			if complete != test.wantDone ||
				(errors.Is(err, ErrMTCSQLEffectConflict) != test.wantFailure) {
				t.Fatalf("completed readback = %t, %v", complete, err)
			}
		})
	}
}
