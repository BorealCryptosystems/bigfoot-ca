// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The public ACVP vectors are read from an explicit local directory. They
// are not redistributed with this module and contain published test keys.
func TestACVPFIPS203(t *testing.T) {
	root := os.Getenv("BIGFOOT_TEST_MLKEM_ACVP_DIR")
	if root == "" {
		t.Skip("set BIGFOOT_TEST_MLKEM_ACVP_DIR to the public ACVP vector directory")
	}
	t.Run("keyGen", func(t *testing.T) {
		prompt := readACVP(t, filepath.Join(root, "ML-KEM-keyGen-FIPS203", "prompt.json.gz"))
		results := readACVP(t, filepath.Join(root, "ML-KEM-keyGen-FIPS203", "expectedResults.json.gz"))
		if len(prompt.Groups) != 3 || len(results.Groups) != len(prompt.Groups) {
			t.Fatalf("unexpected key generation group count: %d/%d", len(prompt.Groups), len(results.Groups))
		}
		count := 0
		for i, group := range prompt.Groups {
			profile := acvpProfile(t, group.ParameterSet)
			result := results.Groups[i]
			if group.ID != result.ID || len(group.Tests) != 25 || len(group.Tests) != len(result.Tests) {
				t.Fatalf("unexpected key generation group %d", group.ID)
			}
			for j, vector := range group.Tests {
				want := result.Tests[j]
				if vector.ID != want.ID {
					t.Fatalf("unmatched key generation case %d", vector.ID)
				}
				seed := append(decodeACVP(t, vector.D), decodeACVP(t, vector.Z)...)
				key, err := DerivePrivateKey(profile, seed)
				clear(seed)
				if err != nil {
					t.Fatalf("case %d: derive: %v", vector.ID, err)
				}
				expanded, err := key.key.MarshalBinary()
				if err != nil {
					t.Fatalf("case %d: marshal: %v", vector.ID, err)
				}
				wantExpanded := decodeACVP(t, want.DK)
				match := bytes.Equal(expanded, wantExpanded)
				clear(expanded)
				clear(wantExpanded)
				if !match {
					t.Fatalf("case %d: expanded key mismatch", vector.ID)
				}
				public, err := key.PublicKey()
				if err != nil {
					t.Fatalf("case %d: public key: %v", vector.ID, err)
				}
				actualPublic, err := public.Bytes()
				if err != nil {
					t.Fatalf("case %d: encode public key: %v", vector.ID, err)
				}
				if !bytes.Equal(actualPublic, decodeACVP(t, want.EK)) {
					t.Fatalf("case %d: public key mismatch", vector.ID)
				}
				key.Destroy()
				count++
			}
		}
		t.Logf("validated %d ACVP key generation cases", count)
	})
	t.Run("decap", func(t *testing.T) {
		prompt := readACVP(t, filepath.Join(root, "ML-KEM-encapDecap-FIPS203", "prompt.json.gz"))
		results := readACVP(t, filepath.Join(root, "ML-KEM-encapDecap-FIPS203", "expectedResults.json.gz"))
		if len(prompt.Groups) != 6 || len(results.Groups) != len(prompt.Groups) {
			t.Fatalf("unexpected decapsulation group count: %d/%d", len(prompt.Groups), len(results.Groups))
		}
		count := 0
		for i, group := range prompt.Groups {
			if group.TestType != "VAL" {
				continue
			}
			profile := acvpProfile(t, group.ParameterSet)
			result := results.Groups[i]
			if group.ID != result.ID || len(group.Tests) != 10 || len(group.Tests) != len(result.Tests) {
				t.Fatalf("unexpected decapsulation group %d", group.ID)
			}
			expanded := decodeACVP(t, group.DK)
			key, err := ParseExpandedPrivateKey(profile, expanded)
			clear(expanded)
			if err != nil {
				t.Fatalf("group %d: private key: %v", group.ID, err)
			}
			for j, vector := range group.Tests {
				want := result.Tests[j]
				if vector.ID != want.ID {
					t.Fatalf("unmatched decapsulation case %d", vector.ID)
				}
				secret, err := Decapsulate(key, decodeACVP(t, vector.C))
				if err != nil {
					t.Fatalf("case %d: decapsulate: %v", vector.ID, err)
				}
				match := bytes.Equal(secret, decodeACVP(t, want.K))
				clear(secret)
				if !match {
					t.Fatalf("case %d: shared secret mismatch", vector.ID)
				}
				count++
			}
		}
		if count != 30 {
			t.Fatalf("unexpected decapsulation case count: %d", count)
		}
		t.Logf("validated %d ACVP decapsulation cases", count)
	})
}

type acvpFile struct {
	Groups []struct {
		ID           int    `json:"tgId"`
		TestType     string `json:"testType"`
		ParameterSet string `json:"parameterSet"`
		DK           string `json:"dk"`
		Tests        []struct {
			ID int    `json:"tcId"`
			D  string `json:"d"`
			Z  string `json:"z"`
			C  string `json:"c"`
			EK string `json:"ek"`
			DK string `json:"dk"`
			K  string `json:"k"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func readACVP(t *testing.T, path string) acvpFile {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var vectors acvpFile
	if err := json.NewDecoder(reader).Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func acvpProfile(t *testing.T, value string) Profile {
	t.Helper()
	profile := Profile(value)
	if _, err := profile.scheme(); err != nil {
		t.Fatalf("unexpected ACVP parameter set %q", value)
	}
	return profile
}

func decodeACVP(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
