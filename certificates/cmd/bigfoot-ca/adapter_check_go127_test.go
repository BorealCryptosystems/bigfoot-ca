// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package main

import (
	"slices"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func TestInspectNativeAdapters(t *testing.T) {
	disabled := true
	for _, adapter := range []provisioner.Interface{
		&provisioner.K8sSA{Name: "account"}, &provisioner.Nebula{Name: "mesh"},
		&provisioner.OIDC{Name: "identity"}, &provisioner.X5C{Name: "delegate"},
		&provisioner.Azure{Name: "azure"}, &provisioner.GCP{Name: "gcp"}, &provisioner.AWS{Name: "aws"},
	} {
		for _, issuer := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
			r := checkResult{Issuer: issuer, Role: "issuer"}
			r.inspect(adapter, &config.AuthConfig{Claims: &provisioner.Claims{DisableRenewal: &disabled}})
			p := r.Policies[0]
			if p.Origin != "adapter" || p.Signature == nil || !slices.Equal(p.Signature.AllowedProfiles, []string{issuer}) ||
				!slices.Equal(p.Methods, []string{"signed-request"}) || !slices.Contains(p.Operations, "issue") ||
				slices.Contains(p.Operations, "renew") || slices.Contains(p.Operations, "rekey") {
				t.Fatalf("wrong static capabilities for %T under %s", adapter, issuer)
			}
		}
		r := checkResult{Issuer: "id-MLDSA44-Ed25519-SHA512", Role: "issuer"}
		if _, x5c := adapter.(*provisioner.X5C); x5c {
			adapter = &provisioner.X5C{Name: "delegate", SignaturePolicy: &provisioner.SignaturePolicy{
				AllowedProfiles: []string{"ECDSA"},
			}}
		}
		r.inspect(adapter, &config.AuthConfig{})
		p := r.Policies[0]
		if _, x5c := adapter.(*provisioner.X5C); x5c {
			if !slices.Contains(p.Operations, "issue") || !slices.Equal(p.Methods, []string{"signed-request"}) ||
				p.Signature == nil || !slices.Equal(p.Signature.AllowedProfiles, []string{"ECDSA"}) {
				t.Fatal("composite X5C capability missing or broadened")
			}
		} else if len(p.Operations) != 0 || len(p.Methods) != 0 || p.Limitation == "" {
			t.Fatalf("unsupported envelope offered for %T", adapter)
		}
	}
	r := checkResult{Role: "issuer", Issuer: "classic"}
	r.inspect(&provisioner.SSHPOP{Name: "ssh"}, &config.AuthConfig{})
	if r.Policies[0].Limitation != "ssh_proof_is_not_x509" || len(r.Policies[0].Operations) != 0 {
		t.Fatal("SSH proof passed as an X.509 request")
	}
}
