// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/hex"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

func TestGenerationHeadsEncodingAndLimits(t *testing.T) {
	record := generationRecordFixture()
	value := GenerationHeadsV1{Instance: record.Identity, PolicyVersion: record.Version, Digest: record.Digest,
		Heads: []GenerationHead{{Log: 7, Size: 1, Root: record.Heads[0].Root}}}
	want, err := hex.DecodeString("01" + strings.Repeat("11", 32) + "0000000000000001" + strings.Repeat("22", 32) +
		"000100070000000000000001" + strings.Repeat("44", 32))
	if err != nil {
		t.Fatal(err)
	}
	data, err := EncodeGenerationHeads(value, len(want))
	if err != nil || !bytes.Equal(data, want) {
		t.Fatal("independent heads wire fixture differs", err)
	}
	decoded, err := DecodeGenerationHeads(data, len(data))
	if err != nil || !reflect.DeepEqual(value, decoded) {
		t.Fatal("heads round trip differs", err)
	}
	for at := 0; at < len(data); at++ {
		if _, err := DecodeGenerationHeads(data[:at], len(data)); err == nil {
			t.Fatalf("truncation accepted at %d", at)
		}
	}
	for _, at := range []int{0, 73, 74, 77} {
		bad := bytes.Clone(data)
		bad[at] = 0xff
		if _, err := DecodeGenerationHeads(bad, len(bad)); err == nil {
			t.Fatalf("invalid encoded header accepted at %d", at)
		}
	}
	zeroLog := bytes.Clone(data)
	zeroLog[75], zeroLog[76] = 0, 0
	if _, err := DecodeGenerationHeads(zeroLog, len(zeroLog)); err == nil {
		t.Fatal("zero log accepted")
	}
	if _, err := EncodeGenerationHeads(value, len(data)-1); err == nil {
		t.Fatal("output budget ignored")
	}
	value.Heads = make([]GenerationHead, math.MaxUint16)
	for i := range value.Heads {
		value.Heads[i] = GenerationHead{Log: uint16(i + 1), Root: merkle.EmptyHash()}
	}
	data, err = EncodeGenerationHeads(value, database.MaxBoundedGetValueBytes)
	if err != nil || len(data) != generationHeadsHeaderBytes+math.MaxUint16*generationHeadBytes {
		t.Fatal("all supported logs do not fit bounded format", err)
	}
	if _, err := DecodeGenerationHeads(data, len(data)); err != nil {
		t.Fatal(err)
	}
	value.Heads[1].Log = 1
	if _, err := EncodeGenerationHeads(value, database.MaxBoundedGetValueBytes); err == nil {
		t.Fatal("duplicate log accepted")
	}
}
