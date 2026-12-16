// Copyright 2026 BorealCryptosystems.
// SPDX-License-Identifier: Apache-2.0

package slh_dsa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/slhcore/internal"
)

type keygenVectors struct {
	TestGroups []struct {
		ParameterSet string `json:"parameterSet"`
		Tests        []struct {
			ID     int    `json:"tcId"`
			SKSeed string `json:"skSeed"`
			SKPRF  string `json:"skPrf"`
			PKSeed string `json:"pkSeed"`
			SK     string `json:"sk"`
			PK     string `json:"pk"`
		} `json:"tests"`
	} `json:"testGroups"`
}

type signVectors struct {
	TestGroups []struct {
		ParameterSet       string `json:"parameterSet"`
		Deterministic      bool   `json:"deterministic"`
		SignatureInterface string `json:"signatureInterface"`
		PreHash            string `json:"preHash"`
		Tests              []struct {
			ID                   int    `json:"tcId"`
			SK                   string `json:"sk"`
			PK                   string `json:"pk"`
			Message              string `json:"message"`
			Context              string `json:"context"`
			HashAlg              string `json:"hashAlg"`
			AdditionalRandomness string `json:"additionalRandomness"`
			Signature            string `json:"signature"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func readVectors(t *testing.T, name string, value any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, value); err != nil {
		t.Fatal(err)
	}
}

func decodeVector(t *testing.T, encoded string) []byte {
	t.Helper()
	value, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestPublicKATKeygen(t *testing.T) {
	var vectors keygenVectors
	readVectors(t, "keygen.json", &vectors)
	if len(vectors.TestGroups) != 12 {
		t.Fatalf("expected 12 parameter sets, got %d", len(vectors.TestGroups))
	}
	count := 0
	for _, group := range vectors.TestGroups {
		params, err := GetParamSet(group.ParameterSet)
		if err != nil || len(group.Tests) != 10 {
			t.Fatalf("invalid group %s: %v", group.ParameterSet, err)
		}
		for _, vector := range group.Tests {
			skseed := decodeVector(t, vector.SKSeed)
			skprf := decodeVector(t, vector.SKPRF)
			pkseed := decodeVector(t, vector.PKSeed)
			expectedSK := decodeVector(t, vector.SK)
			expectedPK := decodeVector(t, vector.PK)
			sk, pk := internal.SLHKeygenInternal(params, skseed, skprf, pkseed)
			actualSK := sk.Bytes()
			actualPK := pk.Bytes()
			if !bytes.Equal(actualSK, expectedSK) || !bytes.Equal(actualPK, expectedPK) {
				t.Fatalf("keygen KAT mismatch: %s case %d", group.ParameterSet, vector.ID)
			}
			clear(skseed)
			clear(skprf)
			clear(pkseed)
			clear(expectedSK)
			clear(actualSK)
			count++
		}
	}
	if count != 120 {
		t.Fatalf("expected 120 keygen cases, got %d", count)
	}
}

func TestPublicKATDeterministicPureSign(t *testing.T) {
	var vectors signVectors
	readVectors(t, "siggen_pure_deterministic.json", &vectors)
	if len(vectors.TestGroups) != 12 {
		t.Fatalf("expected 12 parameter sets, got %d", len(vectors.TestGroups))
	}
	count := 0
	seen := make(map[string]bool)
	for _, group := range vectors.TestGroups {
		if seen[group.ParameterSet] {
			t.Fatalf("duplicate parameter set %s", group.ParameterSet)
		}
		seen[group.ParameterSet] = true
		params, err := GetParamSet(group.ParameterSet)
		if err != nil || !group.Deterministic || group.SignatureInterface != "external" ||
			group.PreHash != "pure" || len(group.Tests) != 7 {
			t.Fatalf("invalid signature group %s: %v", group.ParameterSet, err)
		}
		for _, vector := range group.Tests {
			if vector.HashAlg != "none" {
				t.Fatalf("unexpected pre-hash in case %d", vector.ID)
			}
			rawSK := decodeVector(t, vector.SK)
			rawPK := decodeVector(t, vector.PK)
			message := decodeVector(t, vector.Message)
			context := decodeVector(t, vector.Context)
			expected := decodeVector(t, vector.Signature)
			key, err := LoadSecretKey(params, rawSK)
			if err != nil {
				t.Fatalf("load KAT key %s case %d: %v", group.ParameterSet, vector.ID, err)
			}
			public, err := LoadPublicKey(params, rawPK)
			if err != nil {
				t.Fatalf("load KAT public key %s case %d: %v", group.ParameterSet, vector.ID, err)
			}
			signature, err := SLHSignDeterministic(message, context, key)
			if err != nil {
				t.Fatalf("sign KAT %s case %d: %v", group.ParameterSet, vector.ID, err)
			}
			actual := signature.Bytes()
			if !bytes.Equal(actual, expected) || !SLHVerify(message, signature, context, public) {
				t.Fatalf("signature KAT mismatch: %s case %d", group.ParameterSet, vector.ID)
			}
			clear(rawSK)
			count++
		}
	}
	if count != 84 {
		t.Fatalf("expected 84 signature cases, got %d", count)
	}
}

func katPreHash(name string) (PreHash, string) {
	switch {
	case strings.HasPrefix(name, "SLH-DSA-SHA2-128"):
		return PreHashSHA256, "SHA2-256"
	case strings.HasPrefix(name, "SLH-DSA-SHA2-"):
		return PreHashSHA512, "SHA2-512"
	case strings.HasPrefix(name, "SLH-DSA-SHAKE-128"):
		return PreHashSHAKE128, "SHAKE-128"
	default:
		return PreHashSHAKE256, "SHAKE-256"
	}
}

func TestPublicKATSelectedHashAndRandomizedSign(t *testing.T) {
	var vectors signVectors
	readVectors(t, "siggen_selected_rfc9909.json", &vectors)
	if len(vectors.TestGroups) != 36 {
		t.Fatalf("expected 36 signature groups, got %d", len(vectors.TestGroups))
	}
	expectedSets := make(map[string]bool)
	for _, family := range []string{"SHA2", "SHAKE"} {
		for _, size := range []string{"128", "192", "256"} {
			for _, form := range []string{"s", "f"} {
				expectedSets["SLH-DSA-"+family+"-"+size+form] = true
			}
		}
	}
	seen := make(map[string]map[string]bool)
	for _, group := range vectors.TestGroups {
		if !expectedSets[group.ParameterSet] {
			t.Fatalf("noncanonical parameter set %s", group.ParameterSet)
		}
		params, err := GetParamSet(group.ParameterSet)
		if err != nil || group.SignatureInterface != "external" || len(group.Tests) != 1 {
			t.Fatalf("invalid group %s: %v", group.ParameterSet, err)
		}
		prehash, expectedHash := katPreHash(group.ParameterSet)
		vector := group.Tests[0]
		if group.PreHash == "pure" {
			expectedHash = "none"
		}
		if vector.HashAlg != expectedHash || (group.PreHash != "pure" && group.PreHash != "preHash") {
			t.Fatalf("unexpected hash binding: %s case %d", group.ParameterSet, vector.ID)
		}
		var variant string
		switch {
		case group.Deterministic && group.PreHash == "preHash":
			variant = "Hash-deterministic"
		case !group.Deterministic && group.PreHash == "pure":
			variant = "Pure-randomized"
		case !group.Deterministic && group.PreHash == "preHash":
			variant = "Hash-randomized"
		default:
			t.Fatalf("unexpected signature variant: %s", group.ParameterSet)
		}
		identity := group.ParameterSet + "/" + variant
		if seen[variant] == nil {
			seen[variant] = make(map[string]bool)
		}
		if seen[variant][group.ParameterSet] {
			t.Fatalf("duplicate signature variant %s", identity)
		}
		seen[variant][group.ParameterSet] = true
		rawSK := decodeVector(t, vector.SK)
		rawPK := decodeVector(t, vector.PK)
		message := decodeVector(t, vector.Message)
		context := decodeVector(t, vector.Context)
		expected := decodeVector(t, vector.Signature)
		key, err := LoadSecretKey(params, rawSK)
		if err != nil {
			t.Fatalf("load KAT key %s: %v", identity, err)
		}
		public, err := LoadPublicKey(params, rawPK)
		if err != nil {
			t.Fatalf("load KAT public key %s: %v", identity, err)
		}
		var random io.Reader
		var additional []byte
		if !group.Deterministic {
			additional = decodeVector(t, vector.AdditionalRandomness)
			if len(additional) != int(params.N) {
				t.Fatalf("invalid randomness size: %s", identity)
			}
			random = bytes.NewReader(additional)
		}
		var signature Signature
		if group.PreHash == "pure" {
			signature, err = SLHSign(random, message, context, key)
		} else {
			signature, err = HashSLHSign(random, message, context, prehash, key)
		}
		clear(additional)
		if err != nil || !bytes.Equal(signature.Bytes(), expected) {
			t.Fatalf("published signature mismatch: %s case %d: %v", identity, vector.ID, err)
		}
		verified := false
		if group.PreHash == "pure" {
			verified = SLHVerify(message, signature, context, public)
		} else {
			verified = HashSLHVerify(message, signature, context, prehash, public)
		}
		if !verified {
			t.Fatalf("published signature rejected: %s case %d", identity, vector.ID)
		}
		clear(rawSK)
	}
	if len(seen) != 3 {
		t.Fatalf("expected three signature variants, got %d", len(seen))
	}
	for variant, sets := range seen {
		if len(sets) != 12 {
			t.Fatalf("expected 12 sets for %s, got %d", variant, len(sets))
		}
	}
}
