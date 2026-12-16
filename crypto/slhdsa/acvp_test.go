package slhdsa

import (
	"compress/gzip"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type knownVector struct {
	ParameterSet string `json:"parameterSet"`
	Mode         string `json:"mode"`
	HashAlg      string `json:"hashAlg"`
	Public       string `json:"public"`
	Message      string `json:"message"`
	Context      string `json:"context"`
	Signature    string `json:"signature"`
	TgID         int    `json:"tgId"`
	TcID         int    `json:"tcId"`
}

func TestNISTACVPKnownAnswers(t *testing.T) {
	file, err := os.Open("testdata/acvp-rfc9909.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Close()
	var vectors []knownVector
	if err := json.NewDecoder(compressed).Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 24 {
		t.Fatalf("ACVP vector count = %d", len(vectors))
	}
	sets := map[string]ParameterSet{
		"SLH-DSA-SHA2-128s":  SHA2_128s,
		"SLH-DSA-SHA2-128f":  SHA2_128f,
		"SLH-DSA-SHA2-192s":  SHA2_192s,
		"SLH-DSA-SHA2-192f":  SHA2_192f,
		"SLH-DSA-SHA2-256s":  SHA2_256s,
		"SLH-DSA-SHA2-256f":  SHA2_256f,
		"SLH-DSA-SHAKE-128s": SHAKE_128s,
		"SLH-DSA-SHAKE-128f": SHAKE_128f,
		"SLH-DSA-SHAKE-192s": SHAKE_192s,
		"SLH-DSA-SHAKE-192f": SHAKE_192f,
		"SLH-DSA-SHAKE-256s": SHAKE_256s,
		"SLH-DSA-SHAKE-256f": SHAKE_256f,
	}
	seen := make(map[Profile]bool)
	for _, vector := range vectors {
		t.Run(vector.ParameterSet+"/"+vector.Mode, func(t *testing.T) {
			set, ok := sets[vector.ParameterSet]
			if !ok {
				t.Fatal("unknown vector parameter set")
			}
			mode := Pure
			if vector.Mode == "preHash" {
				mode = Hash
			} else if vector.Mode != "pure" {
				t.Fatal("unknown vector mode")
			}
			profile, err := ProfileFor(set, mode)
			if err != nil {
				t.Fatal(err)
			}
			if seen[profile] {
				t.Fatal("duplicate ACVP profile")
			}
			seen[profile] = true
			public := decodeHex(t, vector.Public)
			message := decodeHex(t, vector.Message)
			context := decodeHex(t, vector.Context)
			signature := decodeHex(t, vector.Signature)
			oid, _ := profile.OID()
			spki, err := asn1.Marshal(subjectPublicKeyInfo{
				Algorithm: algorithmIdentifier{Algorithm: oid},
				PublicKey: asn1.BitString{
					Bytes:     public,
					BitLength: len(public) * 8,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			key, err := ParseSPKI(spki)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyContext(key, profile, message, signature, context); err != nil {
				t.Fatalf("NIST tgId=%d tcId=%d: %v", vector.TgID, vector.TcID, err)
			}
			if mode == Pure {
				if len(context) != 0 || vector.HashAlg != "" {
					t.Fatal("Pure vector has context or hash algorithm")
				}
				if err := Verify(key, profile, message, signature); err != nil {
					t.Fatalf("public Verify rejected NIST Pure vector: %v", err)
				}
			} else {
				if len(context) == 0 {
					t.Fatal("Hash ACVP vector unexpectedly has no context")
				}
				if err := Verify(key, profile, message, signature); !errors.Is(err, ErrSignature) {
					t.Errorf("X.509 empty-context Verify accepted nonempty context: %v", err)
				}
			}
			signature[len(signature)-1] ^= 1
			if err := verifyContext(key, profile, message, signature, context); !errors.Is(err, ErrSignature) {
				t.Errorf("altered NIST signature: %v", err)
			}
		})
	}
	if len(seen) != len(Profiles()) {
		t.Fatalf("ACVP profiles covered = %d", len(seen))
	}
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
