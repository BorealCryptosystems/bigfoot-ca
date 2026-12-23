// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package popkem

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestProofKnownAnswer(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	proof, err := proofFromSecret(secret, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(proof)
	want, err := hex.DecodeString("a7dc78d44788ba714e16e07bc1cc80e745a6c35df845c4919c62aaf487444231")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(proof, want) {
		t.Fatal("ACME PoP proof differs from the known answer")
	}
	verifier := sha256.Sum256(proof)
	if !VerifyProof(verifier, want) {
		t.Fatal("known-answer proof rejected")
	}
}

func TestChallengeProofAllProfiles(t *testing.T) {
	profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, profile := range compositekem.Profiles() {
		if profile.Available() {
			profiles = append(profiles, mlkem.Profile(profile))
		}
	}
	for _, profile := range profiles {
		t.Run(string(profile), func(t *testing.T) {
			privateKey, err := mlkem.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			defer privateKey.Destroy()
			publicKey, err := privateKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			rawOrder := []byte(`{"identifiers":[{"type":"dns","value":"example.test"}],"popKey":"key"}`)
			challenge, err := NewChallenge(publicKey, rawOrder)
			if err != nil {
				t.Fatal(err)
			}
			if len(challenge.Ciphertext) != profile.CiphertextSize() {
				t.Fatal("unexpected challenge ciphertext length")
			}
			if result, err := ClientProof(privateKey, challenge.Ciphertext[:len(challenge.Ciphertext)-1], rawOrder); !errors.Is(err, ErrInput) || result != nil {
				t.Fatal("truncated ciphertext did not fail closed")
			}
			proof, err := ClientProof(privateKey, challenge.Ciphertext, rawOrder)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(proof)
			if !VerifyProof(challenge.Verifier, proof) {
				t.Fatal("valid proof rejected")
			}
			if VerifyProof(challenge.Verifier, challenge.Verifier[:]) {
				t.Fatal("stored verifier accepted as proof")
			}
			if VerifyProof(challenge.Verifier, proof[:len(proof)-1]) {
				t.Fatal("short proof accepted")
			}
			if bytes.Equal(challenge.Verifier[:], proof) {
				t.Fatal("verifier duplicates proof")
			}
			changedOrder := append([]byte(nil), rawOrder...)
			changedOrder = append(changedOrder, ' ')
			wrongOrderProof, err := ClientProof(privateKey, challenge.Ciphertext, changedOrder)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wrongOrderProof)
			if VerifyProof(challenge.Verifier, wrongOrderProof) {
				t.Fatal("different raw newOrder bytes accepted")
			}
			otherKey, err := mlkem.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			defer otherKey.Destroy()
			wrongKeyProof, err := ClientProof(otherKey, challenge.Ciphertext, rawOrder)
			defer clear(wrongKeyProof)
			switch compositekem.Profile(profile) {
			case compositekem.MLKEM768RSA2048, compositekem.MLKEM768RSA3072,
				compositekem.MLKEM768RSA4096, compositekem.MLKEM1024RSA3072:
				// RSA-OAEP rejects the wrong private key during decapsulation.
				if !errors.Is(err, ErrInput) || wrongKeyProof != nil {
					t.Fatal("wrong RSA private key did not fail closed")
				}
			default:
				if err != nil || len(wrongKeyProof) != proofSize {
					t.Fatal("expected a nonmatching proof from the unrelated key")
				}
			}
			if VerifyProof(challenge.Verifier, wrongKeyProof) {
				t.Fatal("different ML-KEM key accepted")
			}
			second, err := NewChallenge(publicKey, rawOrder)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(challenge.Ciphertext, second.Ciphertext) ||
				challenge.Verifier == second.Verifier {
				t.Fatal("challenge reused ciphertext or verifier")
			}
		})
	}
}

func TestRejectMalformedInputs(t *testing.T) {
	privateKey, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer privateKey.Destroy()
	publicKey, err := privateKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewChallenge(nil, []byte(`{}`)); !errors.Is(err, ErrInput) {
		t.Fatalf("nil key: %v", err)
	}
	if _, err := NewChallenge(publicKey, nil); !errors.Is(err, ErrInput) {
		t.Fatalf("empty order: %v", err)
	}
	if _, err := ClientProof(nil, []byte{1}, []byte(`{}`)); !errors.Is(err, ErrInput) {
		t.Fatalf("nil private key: %v", err)
	}
	if _, err := ClientProof(privateKey, []byte{1}, []byte(`{}`)); !errors.Is(err, ErrInput) {
		t.Fatalf("wrong ciphertext length: %v", err)
	}
	if _, err := ClientProof(privateKey, make([]byte, 768), nil); !errors.Is(err, ErrInput) {
		t.Fatalf("empty order: %v", err)
	}
	if VerifyProof([sha256.Size]byte{}, nil) {
		t.Fatal("empty proof accepted")
	}
}
