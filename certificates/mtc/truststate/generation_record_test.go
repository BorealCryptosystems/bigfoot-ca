// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func generationRecordFixture() generationSecurity {
	record := generationSecurity{
		Version:    1,
		Revocation: generationRevocationCRL,
		CRL:        &generationCRL{Number: 9},
		Assurance:  generationAssurance{Mode: generationValidationLocal},
		Heads:      []generationHead{{Log: 7, Size: 1}},
		Ranges:     []generationRange{{Start: math.MaxUint64, End: [9]byte{1}}},
	}
	for i := range record.Identity {
		record.Identity[i] = 0x11
		record.Digest[i] = 0x22
		record.CRL.DERHash[i] = 0x33
		record.Heads[0].Root[i] = 0x44
	}
	return record
}

func TestGenerationSecurityEncoding(t *testing.T) {
	limits := generationRecordLimits{MaxHeads: 2, MaxRanges: 2}
	record := generationRecordFixture()
	// Independent wire fixture: format, identity, policy, revocation, CRL,
	// assurance, one head, and the last possible serial interval [2^64-1,2^64).
	wire := "4d" + strings.Repeat("11", 32) + "0000000000000001" +
		strings.Repeat("22", 32) + "02010000000000000009" +
		strings.Repeat("33", 32) + "01" + strings.Repeat("00", 32) +
		"000100070000000000000001" + strings.Repeat("44", 32) +
		"00000000000000" + "00000001ffffffffffffffff010000000000000000"
	expected, err := hex.DecodeString(wire)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeGenerationSecurity(record, limits)
	if err != nil || !bytes.Equal(encoded, expected) || len(encoded) != 220 {
		t.Fatalf("wire contract: bytes=%x err=%v", encoded, err)
	}
	decoded, err := decodeGenerationSecurity(expected, limits)
	if err != nil || !reflect.DeepEqual(record, decoded) {
		t.Fatalf("decoded record differs: %v", err)
	}
	expected[1] ^= 0xff
	if decoded.Identity != record.Identity {
		t.Fatal("decoded identity aliases its input")
	}
	decoded.Heads[0].Root[0] ^= 0xff
	decoded.CRL.DERHash[0] ^= 0xff
	if record.Heads[0].Root[0] != 0x44 || record.CRL.DERHash[0] != 0x33 {
		t.Fatal("decoded record aliases caller data")
	}
}

func TestGenerationSecurityRefusals(t *testing.T) {
	limits := generationRecordLimits{MaxHeads: 2, MaxRanges: 2}
	valid, err := encodeGenerationSecurity(generationRecordFixture(), limits)
	if err != nil {
		t.Fatal(err)
	}
	for size := 0; size < len(valid); size++ {
		if _, err := decodeGenerationSecurity(valid[:size], limits); err == nil {
			t.Fatalf("truncated record accepted at %d", size)
		}
	}
	mutations := map[string]func([]byte){
		"format":               func(v []byte) { v[0] = 2 },
		"version-zero":         func(v []byte) { clear(v[33:41]) },
		"revocation":           func(v []byte) { v[73] = 0 },
		"crl-tag":              func(v []byte) { v[74] = 2 },
		"crl-absent-nonzero":   func(v []byte) { v[74] = 0 },
		"crl-number-overflow":  func(v []byte) { v[75] = 0x80 },
		"assurance":            func(v []byte) { v[115] = 0 },
		"local-with-spki":      func(v []byte) { v[116] = 1 },
		"too-many-heads":       func(v []byte) { v[148] = 0xff },
		"log-zero":             func(v []byte) { clear(v[150:152]) },
		"tree-overflow":        func(v []byte) { v[152] = 1 },
		"empty-wrong-root":     func(v []byte) { clear(v[152:160]) },
		"attestation-tag":      func(v []byte) { v[192] = 2 },
		"incomplete-tag":       func(v []byte) { v[193] = 2 },
		"prefix-tag":           func(v []byte) { v[194] = 2 },
		"pairs-overflow":       func(v []byte) { v[195] = 0xff },
		"resolutions-overflow": func(v []byte) { v[197] = 0xff },
		"too-many-ranges":      func(v []byte) { v[199] = 0xff },
		"range-end-overflow":   func(v []byte) { v[211] = 2 },
		"noncanonical-2pow64":  func(v []byte) { v[219] = 1 },
		"empty-range": func(v []byte) {
			v[211] = 0
			for i := 212; i < 220; i++ {
				v[i] = 0xff
			}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			input := bytes.Clone(valid)
			mutate(input)
			if _, err := decodeGenerationSecurity(input, limits); !errors.Is(err, ErrState) {
				t.Fatalf("invalid record accepted: %v", err)
			}
		})
	}
	if _, err := decodeGenerationSecurity(append(bytes.Clone(valid), 0), limits); err == nil {
		t.Fatal("trailing byte accepted")
	}
	for _, invalid := range []generationRecordLimits{
		{MaxHeads: 0}, {MaxHeads: 65536}, {MaxHeads: 1, MaxRanges: -1},
		{MaxHeads: 65535, MaxRanges: 57820}, {MaxHeads: 1, MaxRanges: math.MaxInt},
	} {
		if _, err := decodeGenerationSecurity(valid, invalid); !errors.Is(err, ErrLimit) {
			t.Fatalf("invalid budget accepted: %+v, %v", invalid, err)
		}
	}
	if _, err := (generationRecordLimits{MaxHeads: 65535, MaxRanges: 57819}).maxBytes(); err != nil {
		t.Fatal("admitted maximum budget refused", err)
	}
}

func TestGenerationSecurityCanonicalCollections(t *testing.T) {
	limits := generationRecordLimits{MaxHeads: 2, MaxRanges: 2}
	var end [9]byte
	binary.BigEndian.PutUint64(end[1:], 8)
	first := generationRange{Start: 2, End: end}
	for _, start := range []uint64{1, 2, 7, 8} {
		record := generationRecordFixture()
		record.Ranges = []generationRange{first, {Start: start, End: [9]byte{1}}}
		if _, err := encodeGenerationSecurity(record, limits); err == nil {
			t.Fatalf("unordered, overlapping or adjacent range accepted: %d", start)
		}
	}
	for _, log := range []uint16{6, 7} {
		record := generationRecordFixture()
		record.Heads = append(record.Heads, generationHead{Log: log, Root: merkle.EmptyHash()})
		if _, err := encodeGenerationSecurity(record, limits); err == nil {
			t.Fatal("duplicate or unordered log accepted")
		}
	}
	record := generationRecordFixture()
	record.Revocation = generationRevocationNotRequired
	record.Assurance = generationAssurance{Mode: generationValidationDelegated, SPKI: [32]byte{9}}
	record.Heads = append(record.Heads, generationHead{Log: 65535, Root: merkle.EmptyHash()})
	record.Ranges = []generationRange{first, {Start: 9, End: [9]byte{1}}}
	encoded, err := encodeGenerationSecurity(record, limits)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeGenerationSecurity(encoded, limits)
	if err != nil || !reflect.DeepEqual(record, decoded) {
		t.Fatal("valid multi-log state lost a CRL floor in not-required mode", err)
	}
	record.CRL = nil
	record.Heads = nil
	record.Ranges = nil
	encoded, err = encodeGenerationSecurity(record, limits)
	if err != nil || len(encoded) != 154 {
		t.Fatal("empty generation security encoding", err)
	}
	if decoded, err = decodeGenerationSecurity(encoded, limits); err != nil || decoded.CRL != nil || len(decoded.Heads) != 0 || len(decoded.Ranges) != 0 {
		t.Fatal("empty generation security decoding", err)
	}
}

func TestGenerationSecurityBoundedMutationCorpus(t *testing.T) {
	limits := generationRecordLimits{MaxHeads: 2, MaxRanges: 2}
	valid, err := encodeGenerationSecurity(generationRecordFixture(), limits)
	if err != nil {
		t.Fatal(err)
	}
	// A bounded deterministic corpus: every bit of the 220-byte wire fixture.
	// Mutations that still parse must preserve exactly one canonical encoding.
	for i := range valid {
		for bit := byte(1); bit != 0; bit <<= 1 {
			input := bytes.Clone(valid)
			input[i] ^= bit
			decoded, err := decodeGenerationSecurity(input, limits)
			if err != nil {
				continue
			}
			encoded, err := encodeGenerationSecurity(decoded, limits)
			if err != nil || !bytes.Equal(input, encoded) {
				t.Fatalf("noncanonical accepted mutation at byte %d bit %x", i, bit)
			}
		}
	}
}
