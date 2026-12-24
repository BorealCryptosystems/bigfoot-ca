// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestNativePolicySelection(t *testing.T) {
	for _, typ := range []string{"X5C", "OIDC", "AWS", "Azure", "GCP", "K8sSA", "Nebula", "SCEP"} {
		t.Run(typ, func(t *testing.T) {
			parse := func(policy string) Interface {
				var list List
				if err := json.Unmarshal([]byte(fmt.Sprintf(`[{"name":"one","type":%q%s}]`, typ, policy)), &list); err != nil || len(list) != 1 {
					t.Fatalf("parse: %v", err)
				}
				return list[0]
			}
			base := parse("")
			selected := parse(`,"signaturePolicy":{"allowedProfiles":["ECDSA"],"allowedOperations":["issue"]}`)
			if !AllowsSignatureSubject(selected, "classic", "ECDSA") || AllowsSignatureSubject(selected, "classic", "RSA") {
				t.Fatal("classic selection not enforced")
			}
			if SubjectPolicy(selected).AllowsOperation(RevokeX509) {
				t.Fatal("unexpected operation")
			}
			if typ == "SCEP" {
				if ValidateSubjectPolicy(selected, "ML-DSA-44") == nil || AdapterRestriction(selected, "ML-DSA-44", IssueX509) != "scep_cms_response_unavailable" {
					t.Fatal("unavailable CMS response admitted")
				}
				return
			}
			req := X509RequestDecision{
				Provisioner: base, Issuer: "ML-DSA-44", Subject: "ECDSA", Operation: IssueX509,
				Proof: SignedRequest, Active: true, StorageReady: true, EngineReady: true, ProviderReady: true,
			}
			if ResolveX509(req) != "native_issuer_default" {
				t.Fatal("implicit grant")
			}
			req.Provisioner = selected
			if err := ValidateSubjectPolicy(selected, req.Issuer); err != nil || ResolveX509(req) != "" {
				t.Fatalf("explicit decision: %v (%s)", err, ResolveX509(req))
			}
			req.Subject = req.Issuer
			if ResolveX509(req) != "signature_profile_denied" {
				t.Fatal("issuer subject implicitly added")
			}
			req.Subject = "ECDSA"
			req.Provisioner = parse(`,"signaturePolicy":{"allowedProfiles":["Ed25519"]}`)
			if ResolveX509(req) != "signature_profile_denied" {
				t.Fatal("changed policy ignored")
			}
			req.Provisioner = struct{ Interface }{selected}
			if AllowsSignatureSubject(req.Provisioner, "classic", "ECDSA") || ResolveX509(req) == "" {
				t.Fatal("arbitrary wrapper inherited authorization")
			}
			for _, field := range []string{`"signaturePolicy":null`, `"signaturePolicy":{"allowedProfiles":[]}`, `"signaturePolicy":{"allowedProfiles":["RSA"],"unknown":true}`, `"signaturePolicy":{},"signaturePolicy":{}`, `"kemPolicy":{}`} {
				var list List
				if err := json.Unmarshal([]byte(fmt.Sprintf(`[{"type":%q,%s}]`, typ, field)), &list); err == nil && (len(list) != 1 || ValidateSubjectPolicy(list[0], "classic") == nil) {
					t.Fatalf("invalid restriction accepted: %s", field)
				}
			}
		})
	}
	for _, typ := range []string{"SSHPOP", "Other"} {
		var list List
		if err := json.Unmarshal([]byte(fmt.Sprintf(`[{"type":%q,"signaturePolicy":{"allowedProfiles":["RSA"]}}]`, typ)), &list); err == nil {
			t.Fatal("unsupported policy silently dropped")
		}
	}
}

func TestStaticSubjectIntersections(t *testing.T) {
	for _, typ := range []string{"JWK", "ACME", "X5C", "K8sSA", "AWS", "Azure", "GCP", "Nebula", "SCEP", "OIDC"} {
		t.Run(typ, func(t *testing.T) {
			check := func(fields string, allowed bool) {
				t.Helper()
				var list List
				if err := json.Unmarshal([]byte(fmt.Sprintf(`[{"type":%q,"name":"auth",%s}]`, typ, fields)), &list); err != nil {
					t.Fatal(err)
				}
				if err := ValidateSubjectPolicy(list[0], "classic"); (err == nil) != allowed {
					t.Fatalf("expected allowed %t, got %v", allowed, err)
				}
			}
			const client = `"signaturePolicy":{"allowedProfiles":["ECDSA"],"allowedExtendedKeyUsages":["clientAuth"]}`
			check(client, false)
			check(client+`,"options":{"x509":{"template":"template"}}`, true)
			check(`"signaturePolicy":{"allowedProfiles":["ECDSA"],"allowedExtendedKeyUsages":["clientAuth","serverAuth"]}`, true)
			check(`"signaturePolicy":{"allowedProfiles":["ECDSA"],"allowedKeyUsages":["keyEncipherment"]}`, false)
			check(`"signaturePolicy":{"allowedProfiles":["RSA"],"allowedKeyUsages":["digitalSignature"]}`, false)
			check(`"claims":{"disableRenewal":true},"signaturePolicy":{"allowedProfiles":["ECDSA"],"allowedOperations":["renew"]}`, false)
			if typ == "ACME" {
				check(client+`,"challenges":["device-attest-01"]`, true)
			}
		})
	}
}

func TestExplicitX5CSLHSubject(t *testing.T) {
	const profile = "SLH-DSA-SHA2-128s"
	for _, issuer := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(issuer, func(t *testing.T) {
			selected := &X5C{Type: "X5C", Name: "holder"}
			if SignatureSubjectRestriction(selected, issuer, profile, IssueX509) != "native_issuer_default" {
				t.Fatal("missing explicit grant")
			}
			selected.SignaturePolicy = &SignaturePolicy{AllowedProfiles: []string{profile}}
			if ValidateAdapterSettings(selected, issuer, false) == nil {
				t.Fatal("missing proof route ignored")
			}
			if err := ValidateAdapterSettings(selected, issuer, true); err != nil {
				t.Fatal(err)
			}
			if !AllowsSignatureSubject(selected, issuer, profile) || AllowsSignatureSubject(selected, issuer, issuer) {
				t.Fatal("explicit selection not applied")
			}
			if AllowsSignatureSubject(&K8sSA{SignaturePolicy: selected.SignaturePolicy}, issuer, profile) {
				t.Fatal("SLH proof unavailable on this adapter")
			}
		})
	}
}
