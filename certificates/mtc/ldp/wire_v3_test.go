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

func TestRequestV3CanonicalAndBounded(t *testing.T) {
	for _, query := range []string{"v=3&st=8&ed=12"} {
		request, err := ParseRequestV3(query)
		if err != nil {
			t.Fatal(query, err)
		}
		uri, err := RequestURLV3("https://example.test/1/ldp", 256, request)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseRequestV3(uri.RawQuery)
		if err != nil || again != request || len(uri.RawQuery) > MaxQueryBytesV3 {
			t.Fatal("query round trip", err)
		}
		if _, err := RequestURLV3("https://example.test/1/ldp", len(uri.String())-1, request); !errors.Is(err, ErrLimit) {
			t.Fatal("complete URI limit", err)
		}
	}
	for _, query := range []string{"v=2&st=8&ed=12", "v=3&st=8&ed=12&hs=6", "v=3&ed=12&st=8", "st=8&ed=12", "v=1&st=8&ed=12", "v=3&st=8&ed=12&hs=0",
		"v=3&st=08&ed=12", "v=3&st=8&ed=012", "v=3&st=%38&ed=12", "v=3&st=-1&ed=12",
		"v=3&st=8&ed=281474976710656", "v=3&st=8&ed=12&v=3", "v=3&st=8&ed=12&x=6", strings.Repeat("x", 61)} {
		if _, err := ParseRequestV3(query); err == nil {
			t.Fatal("invalid query accepted", query)
		}
	}
}

func TestResponseV3ProofPresenceAndLimits(t *testing.T) {
	limits := Limits{MaxResponseBytes: 16384, MaxLandmarkBytes: 128, MaxCheckpointBytes: 1024, MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2}
	root := merkle.LeafHash([]byte("one"))
	original := ResponseV3{Landmarks: []byte("metadata syntax is checked separately"),
		Checkpoint:  Checkpoint{Size: 1, Root: root, Signatures: []TimedCosignature{{ID: []byte{1}, Timestamp: 10, Signature: []byte{3}}, {ID: []byte{2}, Timestamp: 11, Signature: []byte{4}}}},
		Certificate: SubtreeProof{Source: merkle.Interval{Start: 0, End: 1}, SourceRoot: root, TargetSize: 1, TargetRoot: root}}
	original.Snapshot[0] = 1
	original.Window = merkle.Partition{Version: 1, Cuts: []uint64{0, 1}, Hashes: []merkle.Hash{root}}
	wire, err := MarshalResponseV3(original, limits)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseResponseV3(wire, limits)
	if err != nil || parsed.Checkpoint.Signatures[1].Timestamp != 11 || parsed.Window.VerifyTarget(1, root) != nil {
		t.Fatal(err)
	}
	again, err := MarshalResponseV3(parsed, limits)
	if err != nil || !bytes.Equal(wire, again) {
		t.Fatal("round trip", err)
	}
	for i := range wire {
		if _, err := ParseResponseV3(wire[:i], limits); err == nil {
			t.Fatalf("accepted truncation %d", i)
		}
	}
	for _, bad := range [][]byte{append([]byte("LDPA0002"), wire[8:]...), append(wire, 0)} {
		if _, err := ParseResponseV3(bad, limits); err == nil {
			t.Fatal("invalid response")
		}
	}
	// Removing the framed proof alone must leave the independently
	// verifiable window visible for comparison, never for admission.
	d := decoder{data: wire, pos: len(FormatMarkerV3)}
	if _, err := d.vector(3, limits.MaxLandmarkBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := d.vector(3, limits.MaxCheckpointBytes); err != nil {
		t.Fatal(err)
	}
	offset := d.pos
	if _, err := d.vector(2, 65535); err != nil {
		t.Fatal(err)
	}
	malformed := append(appendVector(bytes.Clone(wire[:offset]), nil, 2), wire[d.pos:]...)
	observed, err := parseObservationV3(malformed, limits)
	if err == nil || observed.Checkpoint.Size != 1 || observed.Window.VerifyTarget(1, root) != nil {
		t.Fatal("lost independent proof or admitted incomplete response")
	}
	if _, err := ParseResponseV3(malformed, limits); err == nil {
		t.Fatal("accepted incomplete response")
	}
	limits.MaxResponseBytes = len(wire) - 1
	if _, err := ParseResponseV3(wire, limits); err == nil {
		t.Fatal("oversize")
	}
}

func FuzzResponseV3(f *testing.F) {
	f.Add([]byte("LDPA0003"))
	f.Add([]byte("LDPA0002"))
	f.Add([]byte("v=3&st=1&ed=2"))
	bounds := Limits{MaxResponseBytes: 65536, MaxLandmarkBytes: 16384, MaxCheckpointBytes: 32768, MaxProofs: 2, MaxHashesPerProof: 96, MaxSignatures: 8}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65537 {
			return
		}
		r, err := ParseResponseV3(b, bounds)
		if err == nil {
			wire, err := MarshalResponseV3(r, bounds)
			if err != nil || !bytes.Equal(wire, b) {
				t.Fatal("accepted noncanonical response")
			}
		}
		if q, err := ParseRequestV3(string(b)); err == nil {
			u, err := RequestURLV3("https://example.test/1/ldp", 256, q)
			if err != nil || u.RawQuery != string(b) {
				t.Fatal("accepted noncanonical query")
			}
		}
	})
}
