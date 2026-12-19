// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"reflect"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestResponseWirePreservesIndependentSignatureTimes(t *testing.T) {
	limits := Limits{
		MaxResponseBytes:   1024,
		MaxLandmarkBytes:   128,
		MaxCheckpointBytes: 512,
		MaxProofs:          2,
		MaxHashesPerProof:  4,
		MaxSignatures:      2,
	}
	response := Response{
		Landmarks: []byte("test landmarks"),
		Checkpoint: Checkpoint{
			Size: 1,
			Signatures: []TimedCosignature{
				{ID: []byte{1}, Timestamp: 10, Signature: []byte{3}},
				{ID: []byte{2}, Timestamp: 11, Signature: []byte{4}},
			},
		},
		Proofs: []SubtreeProof{{
			Source:      merkle.Interval{Start: 0, End: 1},
			TargetSize:  1,
			Consistency: []merkle.Hash{},
		}},
	}
	wire, err := MarshalResponse(response, limits)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseResponse(wire, limits)
	if err != nil || !reflect.DeepEqual(decoded, response) {
		t.Fatalf("response round trip = %+v, %v", decoded, err)
	}

	for _, malformed := range [][]byte{
		append([]byte(nil), wire[:len(wire)-1]...),
		append(append([]byte(nil), wire...), 0),
		append([]byte("LDP-0000"), wire[len(FormatMarker):]...),
	} {
		if _, err := ParseResponse(malformed, limits); err == nil {
			t.Fatal("malformed response accepted")
		}
	}
	limits.MaxResponseBytes = len(wire) - 1
	if _, err := ParseResponse(wire, limits); err == nil {
		t.Fatal("response over configured byte limit accepted")
	}

	response.Checkpoint.Signatures[1].ID = []byte{1}
	if _, err := MarshalResponse(response, Limits{
		MaxResponseBytes:   1024,
		MaxLandmarkBytes:   128,
		MaxCheckpointBytes: 512,
		MaxProofs:          2,
		MaxHashesPerProof:  4,
		MaxSignatures:      2,
	}); err == nil {
		t.Fatal("duplicate cosigner accepted")
	}
}
