// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/rand"
	"testing"
)

func TestProofWireRoundTripAndOwnership(t *testing.T) {
	entry := []byte("entry")
	tree, err := NewTree([][]byte{entry, []byte("next")}, 2)
	if err != nil {
		t.Fatal(err)
	}
	path, err := tree.InclusionProof(0, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	proof := Proof{
		Extensions: []Extension{{Type: 1, Data: []byte{7}}, {Type: 3, Data: []byte{8}}},
		Subtree:    Interval{0, 2},
		Inclusion:  path,
		Signatures: []Cosignature{{ID: []byte{1}, Signature: []byte{2}}, {ID: []byte{0, 0}, Signature: nil}},
	}
	wire, err := MarshalProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseProof(wire, len(wire), 2)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyInclusion(decoded.Subtree.Start, decoded.Subtree.End, 0, LeafHash(entry), decoded.Inclusion, tree.Root()) {
		t.Fatal("round-trip proof does not verify")
	}
	canonical, err := MarshalProof(decoded)
	if err != nil || !bytes.Equal(wire, canonical) {
		t.Fatal("round-trip changed encoding")
	}
	wire[len(wire)-1] ^= 1
	if decoded.Signatures[1].ID[1] != 0 {
		t.Fatal("input mutation changed decoded fields")
	}
	if _, err := ParseProof(wire, len(wire)-1, 2); !errors.Is(err, ErrLimit) {
		t.Fatal("caller limit not enforced")
	}
	if _, err := ParseProof(wire, len(wire), 1); !errors.Is(err, ErrLimit) {
		t.Fatal("caller signer-count limit not enforced")
	}
}

func TestProofWireRefusals(t *testing.T) {
	base, err := MarshalProof(Proof{
		Subtree:    Interval{0, 1},
		Signatures: []Cosignature{{ID: []byte{1}, Signature: []byte{2}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for length := 0; length < len(base); length++ {
		if _, err := ParseProof(base[:length], len(base), 1); err == nil {
			t.Fatalf("truncation at %d accepted", length)
		}
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"trailing":            func(b []byte) []byte { return append(b, 0) },
		"bad-subtree":         func(b []byte) []byte { b[7] = 2; return b },
		"bad-inclusion-width": func(b []byte) []byte { b[15] = 1; return b },
		"empty-cosigner-id":   func(b []byte) []byte { b[19] = 0; return b },
		"oversized-vector":    func(b []byte) []byte { b[16] = 0xff; b[17] = 0xff; b[18] = 0xff; return b },
	} {
		bad := mutate(bytes.Clone(base))
		if _, err := ParseProof(bad, len(bad), 1); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, proof := range map[string]Proof{
		"duplicate-id":          {Subtree: Interval{0, 1}, Signatures: []Cosignature{{ID: []byte{1}}, {ID: []byte{1}}}},
		"wrong-id-order":        {Subtree: Interval{0, 1}, Signatures: []Cosignature{{ID: []byte{2}}, {ID: []byte{1}}}},
		"duplicate-extension":   {Subtree: Interval{0, 1}, Extensions: []Extension{{Type: 1}, {Type: 1}}},
		"wrong-extension-order": {Subtree: Interval{0, 1}, Extensions: []Extension{{Type: 2}, {Type: 1}}},
		"unaligned-subtree":     {Subtree: Interval{1, 4}},
	} {
		if _, err := MarshalProof(proof); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseProof(base, -1, 1); !errors.Is(err, ErrLimit) {
		t.Fatal("negative limit accepted")
	}
	if _, err := MarshalProof(Proof{Subtree: Interval{1, 1}}); err == nil {
		t.Fatal("empty proof subtree accepted")
	}
	emptyRange := bytes.Clone(base)
	emptyRange[13] = 0
	if _, err := ParseProof(emptyRange, len(emptyRange), 1); err == nil {
		t.Fatal("empty proof subtree decoded")
	}
	tooManyNodes := bytes.Clone(base)
	tooManyNodes[15] = 32
	tooManyNodes = append(tooManyNodes[:16], append(make([]byte, 32), tooManyNodes[16:]...)...)
	if _, err := ParseProof(tooManyNodes, len(tooManyNodes), 1); err == nil {
		t.Fatal("inclusion proof too deep for subtree accepted")
	}
	if _, err := MarshalProof(Proof{Subtree: Interval{0, 1}, Signatures: []Cosignature{{ID: make([]byte, 256)}}}); err == nil {
		t.Fatal("oversized cosigner ID accepted")
	}
	ordered, err := MarshalProof(Proof{
		Extensions: []Extension{{Type: 1}, {Type: 2}},
		Subtree:    Interval{0, 1},
		Signatures: []Cosignature{{ID: []byte{1}}, {ID: []byte{2}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Each zero-length extension occupies four bytes after the two-byte list
	// length. Duplicate the second type, then invert the pair.
	for _, replacement := range []byte{1, 0} {
		bad := bytes.Clone(ordered)
		bad[7] = replacement
		if _, err := ParseProof(bad, len(bad), 2); err == nil {
			t.Fatal("unordered or duplicate extension accepted")
		}
	}
	// The two signer IDs are the last bytes of their respective one-byte IDs.
	for _, replacement := range []byte{1, 0} {
		bad := bytes.Clone(ordered)
		bad[len(bad)-3] = replacement
		if _, err := ParseProof(bad, len(bad), 2); err == nil {
			t.Fatal("unordered or duplicate cosigner accepted")
		}
	}
}

// These byte strings are manually transcribed from the TLS presentation
// structures in MTC -09 sections 5.2.1 and 6.2, independently of Marshal.
func TestManualWireVectors(t *testing.T) {
	proofWire, err := hex.DecodeString("0000000000000000000000000001000000000601010002aabb")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ParseProof(proofWire, len(proofWire), 1)
	if err != nil || proof.Subtree != (Interval{0, 1}) || len(proof.Signatures) != 1 ||
		!bytes.Equal(proof.Signatures[0].ID, []byte{1}) || !bytes.Equal(proof.Signatures[0].Signature, []byte{0xaa, 0xbb}) {
		t.Fatalf("manual MTCProof vector: %+v %v", proof, err)
	}
	encoded, err := MarshalProof(proof)
	if err != nil || !bytes.Equal(encoded, proofWire) {
		t.Fatal("manual MTCProof vector changed")
	}
	entryWire, err := hex.DecodeString("0005000300010700013000")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := ParseLogEntry(entryWire)
	if err != nil || entry.Type != 1 || len(entry.Extensions) != 1 || entry.Extensions[0].Type != 3 ||
		!bytes.Equal(entry.Extensions[0].Data, []byte{7}) || !bytes.Equal(entry.Data, []byte{0x30, 0}) {
		t.Fatalf("manual MTCLogEntry vector: %+v %v", entry, err)
	}
	encoded, err = MarshalLogEntry(entry)
	if err != nil || !bytes.Equal(encoded, entryWire) {
		t.Fatal("manual MTCLogEntry vector changed")
	}
}

func TestLogEntryWire(t *testing.T) {
	for _, entry := range []LogEntry{
		{Type: 0},
		{Type: 1, Extensions: []Extension{{Type: 5, Data: []byte{1, 2}}}, Data: []byte{0x30, 0}},
		{Type: 7, Data: []byte{9}},
	} {
		encoded, err := MarshalLogEntry(entry)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := ParseLogEntry(encoded)
		if err != nil || decoded.Type != entry.Type || !bytes.Equal(decoded.Data, entry.Data) {
			t.Fatalf("round trip %+v: %v", entry, err)
		}
	}
	for _, bad := range [][]byte{
		{}, {0}, {0, 4, 0, 1, 0, 0},
		{0, 0, 0, 0, 1},                      // null entry followed by data
		{0, 0, 0, 1},                         // tbs certificate with no contents
		{0, 8, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}, // duplicate extension type
	} {
		if _, err := ParseLogEntry(bad); err == nil {
			t.Errorf("bad log entry accepted: %x", bad)
		}
	}
	if _, err := ParseLogEntry(make([]byte, 1<<16)); !errors.Is(err, ErrLimit) {
		t.Fatal("oversized log entry accepted")
	}
}

// This deterministic adversarial corpus exercises parser totality and
// canonical re-encoding without depending on a fuzz worker or global state.
func TestWireAdversarialCorpus(t *testing.T) {
	rng := rand.New(rand.NewSource(0x4d5443))
	for i := 0; i < 4096; i++ {
		data := make([]byte, rng.Intn(256))
		if _, err := rng.Read(data); err != nil {
			t.Fatal(err)
		}
		if proof, err := ParseProof(data, len(data), 16); err == nil {
			encoded, err := MarshalProof(proof)
			if err != nil || !bytes.Equal(data, encoded) {
				t.Fatalf("noncanonical proof input at case %d: %v", i, err)
			}
		}
		if entry, err := ParseLogEntry(data); err == nil {
			encoded, err := MarshalLogEntry(entry)
			if err != nil || !bytes.Equal(data, encoded) {
				t.Fatalf("noncanonical log entry at case %d: %v", i, err)
			}
		}
	}
}

func TestWireLengthBoundaries(t *testing.T) {
	entry := LogEntry{Type: 1, Data: make([]byte, maxVector16-4)}
	encoded, err := MarshalLogEntry(entry)
	if err != nil || len(encoded) != maxVector16 {
		t.Fatalf("maximum log entry: %v", err)
	}
	if _, err := ParseLogEntry(encoded); err != nil {
		t.Fatal(err)
	}
	entry.Data = append(entry.Data, 0)
	if _, err := MarshalLogEntry(entry); !errors.Is(err, ErrLimit) {
		t.Fatal("oversized log entry accepted")
	}
	vector := make([]byte, 3+maxVector24)
	vector[0], vector[1], vector[2] = 0xff, 0xff, 0xff
	d := decoder{data: vector}
	if content, err := d.vector(3); err != nil || len(content) != maxVector24 || !d.done() {
		t.Fatalf("maximum 24-bit field: %v", err)
	}
	if _, err := ParseProof(vector, maxVector24, 16); !errors.Is(err, ErrLimit) {
		t.Fatal("effective caller limit not enforced before parsing")
	}
}

func BenchmarkParseProofShortCosignatures(b *testing.B) {
	proof := Proof{Subtree: Interval{0, 1}}
	for i := 0; i < 1000; i++ {
		proof.Signatures = append(proof.Signatures, Cosignature{ID: []byte{byte(i >> 8), byte(i)}})
	}
	encoded, err := MarshalProof(proof)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(encoded)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseProof(encoded, len(encoded), 1000); err != nil {
			b.Fatal(err)
		}
	}
}
