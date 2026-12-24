// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func TestEffectiveDefaultLeafSelection(t *testing.T) {
	for _, typ := range []string{"JWK", "ACME", "X5C", "AWS", "Azure", "GCP", "OIDC", "K8sSA", "SCEP", "Nebula"} {
		t.Run(typ, func(t *testing.T) {
			for _, profiles := range [][]string{{"RSA"}, {"ECDSA"}, {"RSA", "ECDSA"}, {"ECDSA", "RSA"}, {"Ed25519", "RSA", "ECDSA"}} {
				data, err := json.Marshal(profiles)
				if err != nil {
					t.Fatal(err)
				}
				var adapters List
				if err = json.Unmarshal([]byte(fmt.Sprintf(`[{"type":%q,"name":"leaf","signaturePolicy":{"allowedProfiles":%s,"allowedKeyUsages":["digitalSignature"]}}]`, typ, data)), &adapters); err != nil || len(adapters) != 1 {
					t.Fatalf("decode policy: %v", err)
				}
				item := adapters[0]
				policy := SubjectPolicy(item)
				if policy == nil {
					t.Fatal("missing policy")
				}
				err = ValidateSubjectPolicy(item, "classic")
				if slices.Contains(profiles, "RSA") {
					var conflict *ConfigurationConflict
					if !errors.As(err, &conflict) || conflict.Diagnostic == nil || conflict.Diagnostic.Reason != "rsa_key_encipherment_required" || conflict.Diagnostic.Profile != "RSA" || conflict.Diagnostic.Operation != "issue" {
						t.Fatalf("not a specific RSA conflict for %v: %v", profiles, err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				policy.AllowedKeyUsages = []string{"digitalSignature", "keyEncipherment"}
				if err = ValidateSubjectPolicy(item, "classic"); err != nil {
					t.Fatal(err)
				}
				for _, profile := range []string{"RSA", "ECDSA", "Ed25519"} {
					if AllowsSignatureSubject(item, "classic", profile) != slices.Contains(profiles, profile) {
						t.Fatalf("unexpected selection of %s for %v", profile, profiles)
					}
				}
				for _, eku := range [][]string{{"clientAuth"}, {"serverAuth"}, {"clientAuth", "serverAuth"}} {
					policy.AllowedExtendedKeyUsages = eku
					if err = ValidateSubjectPolicy(item, "classic"); (err == nil) != (len(eku) == 2) {
						t.Fatalf("unexpected default EKU decision for %v: %v", eku, err)
					}
				}
			}
		})
	}
}

func TestEffectiveRenewalClaims(t *testing.T) {
	cfg := Config{Claims: Claims{DisableRenewal: new(true)}}
	for _, typ := range []string{"JWK", "X5C", "AWS", "Azure", "GCP", "OIDC", "K8sSA", "Nebula"} {
		t.Run(typ, func(t *testing.T) {
			for _, local := range []string{"", `, "claims":{}`, `, "claims":{"disableRenewal":true}`, `, "claims":{"disableRenewal":false}`} {
				var adapters List
				if err := json.Unmarshal([]byte(fmt.Sprintf(`[{"type":%q,"name":"holder","signaturePolicy":{"allowedProfiles":["ECDSA"]}%s}]`, typ, local)), &adapters); err != nil || len(adapters) != 1 {
					t.Fatalf("decode policy: %v", err)
				}
				item := adapters[0]
				controls, _ := subjectSettings(item)
				disabled := local != `, "claims":{"disableRenewal":false}`
				claimer := Claimer{global: cfg.Claims, claims: controls.claims}
				if RenewalDisabled(item, RenewX509, cfg.Claims) != disabled || claimer.IsDisableRenewal() != disabled {
					t.Fatal("static and runtime claims disagree")
				}
				for _, ops := range [][]string{nil, {"issue"}, {"renew"}, {"rekey"}, {"issue", "renew"}, {"issue", "rekey", "renew"}} {
					controls.policy.AllowedOperations = ops
					for _, op := range []X509Operation{RenewX509, RekeyX509} {
						decision := X509RequestDecision{
							Provisioner:   item,
							Operation:     op,
							Proof:         HeldCertificate,
							Issuer:        "classic",
							Subject:       "ECDSA",
							Active:        true,
							StorageReady:  true,
							ProviderReady: true,
							EngineReady:   true,
						}
						want := ""
						if ops != nil && !slices.Contains(ops, string(op)) {
							want = "operation_denied"
						} else if disabled {
							want = "renewal_disabled"
						}
						if reason := ResolveX509WithClaims(decision, cfg.Claims); reason != want {
							t.Fatalf("unexpected %s decision %q, want %q", op, reason, want)
						}
					}
					err := cfg.ValidateAdapterSettings(item)
					if !disabled || !slices.Contains(ops, "renew") && !slices.Contains(ops, "rekey") {
						if err != nil {
							t.Fatal(err)
						}
						continue
					}
					var conflict *ConfigurationConflict
					if !errors.As(err, &conflict) || conflict.Diagnostic == nil || conflict.Diagnostic.Reason != "renewal_disabled" || conflict.Diagnostic.Provisioner != "holder" || conflict.Diagnostic.Field != "signaturePolicy.allowedOperations" || !slices.Contains(ops, conflict.Diagnostic.Operation) {
						t.Fatalf("incorrect conflict for %v: %v", ops, err)
					}
				}
			}
		})
	}
}
