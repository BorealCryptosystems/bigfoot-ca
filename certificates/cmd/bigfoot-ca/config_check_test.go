// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckConfig(t *testing.T) {
	for _, name := range []string{"classic", "mixed"} {
		path := filepath.Join("..", "..", "..", "docs", "examples", name+"-policy.json")
		var b bytes.Buffer
		if err := checkConfiguration([]string{"--json", path}, &b); err != nil {
			t.Fatal(err)
		}
		var result checkResult
		if err := json.Unmarshal(b.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if !result.Valid || len(result.Unknowns) == 0 || len(result.Policies) == 0 {
			t.Fatal("missing policy output")
		}
		if name == "mixed" && (len(result.Policies) != 2 || result.Policies[1].Origin != "provisioner" || result.Policies[0].Signature.AllowedExtendedKeyUsages[0] != "clientAuth") {
			t.Fatal("lost mixed restrictions")
		}
		if name == "classic" && result.Policies[0].Origin != "issuer defaults" {
			t.Fatal("lost default origin")
		}
		b.Reset()
		if err := checkConfiguration([]string{path}, &b); err != nil || !strings.Contains(b.String(), "Unverified:") {
			t.Fatal("invalid text report")
		}
	}
	path := filepath.Join(t.TempDir(), "bad.json")
	for _, fragment := range []string{
		`"challenges":[]`, `"signaturePolicy":null`, `"signaturePolicy":{"allowedProfiles":["Ed25519"],"allowedOperations":["renew"]}`,
		`"signaturePolicy":{"allowedProfiles":["RSA"],"allowedOperations":[]}`,
		`"signaturePolicy":{"allowedProfiles":["RSA"]},"signaturePolicy":{"allowedProfiles":["ECDSA"]}`,
	} {
		data := []byte(`{"password":"do-not-print","authority":{"provisioners":[{"type":"ACME","name":"blocked",` + fragment + `}]}}`)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := checkConfiguration([]string{path, "--json"}, &b); err == nil || bytes.Contains(b.Bytes(), []byte("do-not-print")) || !json.Valid(b.Bytes()) {
			t.Fatal("invalid configuration accepted or secret leaked")
		}
	}
}

func TestOfflineConflictDiagnostics(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "examples", "classic-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, provisioners, diagnostic string
	}{
		{"duplicate", `[{"type":"ACME","name":"orders"},{"type":"ACME","name":"orders"}]`, "same id"},
		{"usage", `[{"type":"ACME","name":"orders","signaturePolicy":{"allowedProfiles":["ECDSA"],"allowedKeyUsages":["digitalSignature"]},"kemPolicy":{"allowedProfiles":["ML-KEM-768"]},"kemEnrollment":{"allowedMethods":["acme-pop-01"],"defaultMethod":"acme-pop-01","requireCryptographicProof":true}}]`, "signaturePolicy.allowedKeyUsages must include keyEncipherment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "ca.json")
			var config map[string]any
			if err := json.Unmarshal(base, &config); err != nil {
				t.Fatal(err)
			}
			config["authority"].(map[string]any)["provisioners"] = json.RawMessage(tc.provisioners)
			config["db"].(map[string]any)["dataSource"] = filepath.Join(dir, "untouched.db")
			data, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if checkConfiguration([]string{"--json", path}, &out) == nil {
				t.Fatal("conflict accepted")
			}
			var result checkResult
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Valid || len(result.Incompatibilities) != 1 || !strings.Contains(result.Incompatibilities[0], "orders") || !strings.Contains(result.Incompatibilities[0], tc.diagnostic) {
				t.Fatalf("missing diagnostic %s", out.Bytes())
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatal("unexpected store mutation")
			}
		})
	}
}
