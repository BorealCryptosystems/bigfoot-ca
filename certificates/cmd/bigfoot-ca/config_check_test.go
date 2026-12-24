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
