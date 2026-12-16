// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

type largeInclusionVector struct {
	Index       string
	Start       string
	End         string
	EntryHash   string
	SubtreeHash string
	Proof       string
}

type largeConsistencyVector struct {
	Start       string
	End         string
	TreeSize    string
	SubtreeHash string
	TreeHash    string
	Proof       string
}

func parseNumber(t *testing.T, value string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func parseHash(t *testing.T, value string) Hash {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("bad vector hash: %v", err)
	}
	var h Hash
	copy(h[:], decoded)
	return h
}

func parsePath(t *testing.T, value string) []Hash {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded)%32 != 0 {
		t.Fatalf("bad vector path: %v", err)
	}
	path := make([]Hash, len(decoded)/32)
	for i := range path {
		copy(path[i][:], decoded[i*32:(i+1)*32])
	}
	return path
}

func TestLargeInclusionVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/large_inclusion_proofs.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []largeInclusionVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, v := range vectors {
		index, start, end := parseNumber(t, v.Index), parseNumber(t, v.Start), parseNumber(t, v.End)
		if end > MaxTreeSize {
			continue
		}
		path := parsePath(t, v.Proof)
		leaf, subtree := parseHash(t, v.EntryHash), parseHash(t, v.SubtreeHash)
		if !VerifyInclusion(start, end, index, leaf, path, subtree) {
			t.Fatalf("large inclusion %d [%d,%d)", index, start, end)
		}
		if len(path) > 0 && VerifyInclusion(start, end, index, leaf, path[:len(path)-1], subtree) {
			t.Fatal("truncated large inclusion accepted")
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no MTC-sized inclusion vectors")
	}
	t.Logf("validated %d MTC-sized inclusion vectors", checked)
}

func TestLargeConsistencyVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/large_consistency_proofs.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []largeConsistencyVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, v := range vectors {
		start, end, size := parseNumber(t, v.Start), parseNumber(t, v.End), parseNumber(t, v.TreeSize)
		if size > MaxTreeSize {
			continue
		}
		path := parsePath(t, v.Proof)
		subtree, full := parseHash(t, v.SubtreeHash), parseHash(t, v.TreeHash)
		if !VerifyConsistency(size, start, end, path, subtree, full) {
			t.Fatalf("large consistency %d [%d,%d)", size, start, end)
		}
		if len(path) > 0 && VerifyConsistency(size, start, end, path[:len(path)-1], subtree, full) {
			t.Fatal("truncated large consistency accepted")
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no MTC-sized consistency vectors")
	}
	t.Logf("validated %d MTC-sized consistency vectors", checked)
}
