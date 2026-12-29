// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestRequestV2CanonicalAndBounded(t *testing.T) {
	for _, query := range []string{"v=2&st=8&ed=12", "v=2&st=8&ed=12&hs=6", "hs=6&ed=12&st=8&v=2"} {
		request, err := ParseRequestV2(query)
		if err != nil {
			t.Fatal(query, err)
		}
		uri, err := RequestURLV2("https://example.test/1/ldp", 256, request)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseRequestV2(uri.RawQuery)
		if err != nil || again != request || len(uri.RawQuery) > 60 {
			t.Fatal("query round trip", err)
		}
		if _, err := RequestURLV2("https://example.test/1/ldp", len(uri.String())-1, request); !errors.Is(err, ErrLimit) {
			t.Fatal("complete URI limit", err)
		}
	}
	for _, query := range []string{"st=8&ed=12", "v=1&st=8&ed=12", "v=2&st=8&ed=12&hs=0",
		"v=2&st=08&ed=12", "v=2&st=8&ed=12&hs=06", "v=2&st=8&ed=12&hs=%36", "v=2&st=8&ed=12&hs=-1",
		"v=2&st=8&ed=12&hs=281474976710656", "v=2&st=8&ed=12&v=2", "v=2&st=8&ed=12&x=6", strings.Repeat("x", 61)} {
		if _, err := ParseRequestV2(query); err == nil {
			t.Fatal("invalid query accepted", query)
		}
	}
}

func TestResponseV2ProofPresenceAndLimits(t *testing.T) {
	limits := Limits{MaxResponseBytes: 16384, MaxLandmarkBytes: 128, MaxCheckpointBytes: 1024, MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2}
	root := merkle.LeafHash([]byte("one"))
	original := ResponseV2{Landmarks: []byte("metadata syntax is checked separately"),
		Checkpoint:  Checkpoint{Size: 1, Root: root, Signatures: []TimedCosignature{{ID: []byte{1}, Timestamp: 10, Signature: []byte{3}}, {ID: []byte{2}, Timestamp: 11, Signature: []byte{4}}}},
		Certificate: SubtreeProof{Source: merkle.Interval{Start: 0, End: 1}, SourceRoot: root, TargetSize: 1, TargetRoot: root}}
	for _, present := range []bool{false, true} {
		response := original
		if present {
			response.Head = &HeadConsistencyProof{}
		}
		wire, err := MarshalResponseV2(response, limits)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseResponseV2(wire, limits)
		if err != nil || (parsed.Head != nil) != present || parsed.Checkpoint.Signatures[1].Timestamp != 11 {
			t.Fatal("lost proof presence/time", err)
		}
		if present && len(parsed.Head.Hashes) != 0 {
			t.Fatal("empty proof gained hashes")
		}
		again, err := MarshalResponseV2(parsed, limits)
		if err != nil || !bytes.Equal(again, wire) {
			t.Fatal("noncanonical round trip", err)
		}
		for i := 0; i < len(wire); i++ {
			if _, err := ParseResponseV2(wire[:i], limits); err == nil {
				t.Fatal("truncation accepted", i)
			}
		}
		for _, bad := range [][]byte{append(append([]byte(nil), wire...), 0), append([]byte(FormatMarker), wire[8:]...)} {
			if _, err := ParseResponseV2(bad, limits); err == nil {
				t.Fatal("trailing or other-version wire accepted")
			}
		}
		small := limits
		small.MaxResponseBytes = len(wire) - 1
		if _, err := ParseResponseV2(wire, small); err == nil {
			t.Fatal("size bound ignored")
		}
	}
	original.Head = &HeadConsistencyProof{Hashes: make([]merkle.Hash, 97)}
	if _, err := MarshalResponseV2(original, limits); err == nil {
		t.Fatal("overlong head proof accepted")
	}
}

func TestHeadV2DiagnosticSemantics(t *testing.T) {
	root := merkle.LeafHash([]byte("one"))
	head := &LocalHead{Size: 1, Root: root}
	response := ResponseV2{Checkpoint: Checkpoint{Size: 1, Root: root}, Head: &HeadConsistencyProof{}}
	if err := verifyHeadV2(response, head); err != nil {
		t.Fatal("same head requires present empty proof", err)
	}
	response.Head = nil
	if err := verifyHeadV2(response, head); !errors.Is(err, ErrContinuityMissing) {
		t.Fatal(err)
	}
	response.Checkpoint.Root[0] ^= 1
	if err := verifyHeadV2(response, head); !errors.Is(err, ErrCheckpointDivergence) {
		t.Fatal(err)
	}
	head.Size = 2
	if err := verifyHeadV2(response, head); !errors.Is(err, ErrCheckpointOlder) {
		t.Fatal(err)
	}
	response.Head = &HeadConsistencyProof{}
	if err := verifyHeadV2(response, nil); err == nil {
		t.Fatal("unsolicited head proof accepted")
	}
}
