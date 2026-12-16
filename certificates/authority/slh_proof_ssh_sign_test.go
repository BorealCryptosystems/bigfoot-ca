// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseSLHProofV1SSHSignApplication(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshKey, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	good, err := json.Marshal(map[string]any{
		"subject": "user", "publicKey": sshKey.Marshal(),
		"certType": "user", "keyID": "user",
		"principals": []string{"user"},
		"step": map[string]any{"ssh": map[string]any{
			"certType": "user", "keyID": "user",
			"principals": []string{"user"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	application, key, _, _, claims, err :=
		parseSLHProofV1SSHSignApplication(good, 768<<10, 96<<10, 96<<10)
	if err != nil || key == nil || application.Subject != "user" ||
		claims["subject"] != "user" {
		t.Fatalf("valid SSH application rejected: %v", err)
	}
	for _, test := range []struct{ name, raw string }{
		{"no subject", `{"publicKey":"YQ==","step":{"ssh":{}}}`},
		{"no public key", `{"subject":"user","step":{"ssh":{}}}`},
		{"no SSH constraints", `{"subject":"user","publicKey":"YQ=="}`},
		{"unknown field", `{"subject":"user","publicKey":"YQ==","step":{"ssh":{}},"admin":true}`},
		{"trailing JSON", `{"subject":"user"}{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, _, _, _, err := parseSLHProofV1SSHSignApplication(
				[]byte(test.raw), 768<<10, 96<<10, 96<<10); err == nil {
				t.Fatal("invalid SSH application accepted")
			}
		})
	}
	if _, _, _, _, _, err := parseSLHProofV1SSHSignApplication(
		good, 1, 96<<10, 96<<10); err == nil {
		t.Fatal("SSH request beyond configured limit was accepted")
	}
	low, high := 1, 96<<10
	for low < high {
		middle := (low + high + 1) / 2
		application.Subject = strings.Repeat("x", middle)
		if slhProofSSHApplicationWithinLimit(application, 96<<10) {
			low = middle
		} else {
			high = middle - 1
		}
	}
	application.Subject = strings.Repeat("x", low)
	maximum, err := json.Marshal(application)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := parseSLHProofV1SSHSignApplication(
		maximum, 768<<10, 96<<10, 96<<10); err != nil {
		t.Fatalf("exact decoded application limit was refused: %v", err)
	}
	application.Subject += "x"
	tooLarge, err := json.Marshal(application)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := parseSLHProofV1SSHSignApplication(
		tooLarge, 768<<10, 96<<10, 96<<10); err == nil {
		t.Fatal("decoded application limit +1 was accepted")
	}
}
