// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHProfileNamesAreExactAndProviderIsCheckedLater(t *testing.T) {
	for _, profile := range slhdsa.Profiles() {
		name := profile.String()
		if !IsSLH(name) || CheckX509Profile(name, "softkms") != nil ||
			CheckX509Profile(name, "candidate-kms") != nil {
			t.Fatalf("RFC 9909 profile %s was excluded before signer binding", name)
		}
	}
	for _, name := range []string{"SLH-DSA-SHA2-128s ", "slh-dsa-sha2-128s", "SLH-DSA-SHA2-128x"} {
		if IsSLH(name) || CheckX509Profile(name, "softkms") == nil {
			t.Fatalf("unknown SLH profile %q accepted", name)
		}
	}
}

func TestSLHCapabilityMatrixDistinguishesLocalAndExternalProviders(t *testing.T) {
	entries := make(map[string]Entry)
	for _, entry := range Current().Entries {
		if IsSLH(entry.Algorithm) {
			entries[entry.Algorithm+"/"+entry.Operation+"/"+entry.Provider] = entry
		}
	}
	if len(entries) != len(slhdsa.Profiles())*26 {
		t.Fatalf("SLH matrix has %d entries, want %d",
			len(entries), len(slhdsa.Profiles())*26)
	}
	for _, profile := range slhdsa.Profiles() {
		name := profile.String()
		for _, operation := range []string{
			"key.generate", "sign", "verify", "x509.issue",
			"x509.renew", "x509.rekey", "x509.revoke",
		} {
			entry, ok := entries[name+"/"+operation+"/softkms"]
			if !ok || entry.Status != Available || entry.MinimumGo != "1.26" {
				t.Fatalf("local %s %s capability = %+v", name, operation, entry)
			}
		}
		issue, ok := entries[name+"/acme.issue/softkms"]
		if !ok || issue.Status != Available || issue.Protocol != "acme" ||
			issue.MinimumGo != "1.26" || issue.Reason != "" {
			t.Fatalf("ACME subject capability for %s = %+v", name, issue)
		}
		ssh, ok := entries[name+"/ssh.issue/softkms"]
		if !ok || ssh.Status != Unavailable {
			t.Fatalf("SSH subject capability for %s = %+v", name, ssh)
		}
		identity, ok := entries[name+"/tls.identity/softkms"]
		if !ok || identity.Protocol != "tls" || identity.MinimumGo != "1.27" {
			t.Fatalf("TLS identity metadata for %s = %+v", name, identity)
		}
		if profile.Mode() == slhdsa.Pure {
			if identity.Status != Available || identity.Reason != "" {
				t.Fatalf("pure TLS identity for %s = %+v", name, identity)
			}
		} else if identity.Status != Unavailable || identity.Reason == "" {
			t.Fatalf("prehashed TLS identity for %s = %+v", name, identity)
		}
		for _, provider := range []string{
			"cloudkms", "awskms", "azurekms", "yubikey",
			"tpmkms", "sshagentkms", "capi", "mackms", "kms",
		} {
			entry, ok := entries[name+"/x509.issue/"+provider]
			if !ok || entry.Status != NotVerified || entry.Reason != SLHProviderReason {
				t.Fatalf("external %s %s capability = %+v", name, provider, entry)
			}
		}
		for _, operation := range []string{
			"key.generate", "sign", "verify", "x509.issue",
			"x509.renew", "x509.rekey", "x509.revoke",
		} {
			entry, ok := entries[name+"/"+operation+"/pkcs11"]
			want := NotVerified
			if !pkcs11Compiled {
				want = Unavailable
			}
			if !ok || entry.Status != want {
				t.Fatalf("PKCS #11 %s %s capability = %+v", name, operation, entry)
			}
		}
	}
}
