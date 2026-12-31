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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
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

func TestCheckConfigStartupRequirements(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "examples", "classic-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(map[string]any){
		"unknown store":     func(c map[string]any) { c["db"].(map[string]any)["type"] = "not-a-driver" },
		"sql identity":      func(c map[string]any) { c["db"].(map[string]any)["type"] = "postgresql" },
		"local identity":    func(c map[string]any) { c["authority"].(map[string]any)["authorityId"] = " invalid " },
		"limits without db": func(c map[string]any) { delete(c, "db"); c["acmeOrderLimits"] = map[string]any{} },
		"strict without db": func(c map[string]any) { delete(c, "db"); c["requireClientCertificate"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			var c map[string]any
			if err := json.Unmarshal(base, &c); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			c["db"].(map[string]any)["dataSource"] = filepath.Join(dir, "private-marker")
			c["password"] = "private-marker"
			change(c)
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "config.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{path}, {"--json", path}} {
				var report bytes.Buffer
				if err := checkConfiguration(args, &report); err == nil {
					t.Error("invalid service configuration accepted")
				}
				if strings.Contains(report.String(), "private-marker") {
					t.Fatal("disclosed private value")
				}
			}
			cfg, err := config.LoadConfiguration(path)
			if err != nil {
				t.Fatal(err)
			}
			boundary := ca.CheckServiceConfiguration(cfg)
			if boundary == nil {
				t.Fatal("expected static refusal before storage")
			}
			if _, err := ca.New(cfg); err == nil || err.Error() != boundary.Error() {
				t.Fatal("startup and static refusal differ")
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatal("unexpected store creation")
			}
		})
	}
}

func TestCheckConfigCompositeKeySelection(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "examples", "classic-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	const marker = "untrusted-selection-marker"
	key := filepath.Join(t.TempDir(), marker)
	ref, err := softkms.CompositeReference(key)
	if err != nil {
		t.Fatal(err)
	}
	const profile = "id-MLDSA44-Ed25519-SHA512"
	managed := map[string]string{"type": "softkms"}
	for _, tc := range []struct {
		name, profile, key string
		kms                map[string]string
		want               string
	}{
		{"local", profile, key, nil, ""},
		{"managed", profile, ref, managed, ""},
		{"empty", profile, key, map[string]string{}, "explicit kms.type=softkms"},
		{"plain-path", profile, key, managed, "canonical softkms:composite"},
		{"missing-manager", profile, ref, nil, "requires kms.type=softkms"},
		{"extra-option", profile, ref, map[string]string{"type": "softkms", "uri": marker}, "without additional provider options"},
		{"invalid-provider", profile, key, map[string]string{"uri": "invalid://bad%zz;" + marker}, "cannot load configuration"},
		{"classic-empty", "", key, map[string]string{}, ""},
		{"classic-softkms", "", key, managed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg map[string]any
			if err := json.Unmarshal(base, &cfg); err != nil {
				t.Fatal(err)
			}
			if tc.profile != "" {
				cfg["authority"].(map[string]any)["x509Profile"] = tc.profile
			}
			cfg["key"] = tc.key
			if tc.kms != nil {
				cfg["kms"] = tc.kms
			}
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "ca.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			var report, text bytes.Buffer
			jsonErr := checkConfiguration([]string{"--json", path}, &report)
			textErr := checkConfiguration([]string{path}, &text)
			var result checkResult
			if err := json.Unmarshal(report.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(report.String(), marker) || strings.Contains(text.String(), marker) {
				t.Fatal("key path or provider option disclosed")
			}
			if tc.want == "" {
				if jsonErr != nil || textErr != nil || !result.Valid || !strings.Contains(text.String(), "Valid: true") {
					t.Fatalf("valid selection rejected: %v", result.Incompatibilities)
				}
				return
			}
			if jsonErr == nil || textErr == nil || result.Valid || len(result.Incompatibilities) != 1 {
				t.Fatal("expected one refusal and a failure status in both formats")
			}
			reason := result.Incompatibilities[0]
			if !strings.Contains(reason, tc.want) || !strings.Contains(text.String(), "Incompatible: "+reason) {
				t.Fatalf("unexpected selection diagnostic: %s", reason)
			}
			if tc.name != "invalid-provider" && !strings.Contains(reason, "omit kms entirely") {
				t.Fatal("missing local key guidance")
			}
		})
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
