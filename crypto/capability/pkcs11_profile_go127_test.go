//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package capability

import "testing"

func TestPKCS11ProfileGuardAllowsRuntimeCheckedMLDSA(t *testing.T) {
	if pkcs11Compiled {
		if err := CheckX509Profile("ML-DSA-44", "pkcs11"); err != nil {
			t.Fatal(err)
		}
		if err := CheckKeyGeneration("ML-DSA-44", "pkcs11"); err != nil {
			t.Fatal(err)
		}
	} else if CheckX509Profile("ML-DSA-44", "pkcs11") == nil ||
		CheckKeyGeneration("ML-DSA-44", "pkcs11") == nil {
		t.Fatal("disabled PKCS #11 provider was accepted")
	}
	for _, provider := range []string{"awskms", "cloudkms", "unknown"} {
		if CheckX509Profile("ML-DSA-44", provider) == nil ||
			CheckKeyGeneration("ML-DSA-44", provider) == nil {
			t.Fatalf("unverified provider %q was accepted", provider)
		}
	}
	found := false
	for _, entry := range Current().Entries {
		if entry.Algorithm == "ML-DSA-44" && entry.Provider == "pkcs11" &&
			entry.Operation == "key.generate" {
			found = true
			want := NotVerified
			if !pkcs11Compiled {
				want = Unavailable
			}
			if entry.Status != want {
				t.Fatalf("generic PKCS #11 module was advertised as verified: %s", entry.Status)
			}
		}
	}
	if !found {
		t.Fatal("PKCS #11 capability row is absent")
	}
	for _, operation := range []string{
		"key.generate", "sign", "verify", "x509.issue",
		"x509.renew", "x509.rekey", "x509.revoke", "acme.issue", "mtc.cosign",
	} {
		seen := false
		for _, entry := range Current().Entries {
			if entry.Algorithm == "ML-DSA-44" && entry.Provider == "pkcs11" &&
				entry.Operation == operation {
				seen = true
				if entry.Reason == "" {
					t.Fatalf("PKCS #11 %s omitted qualification limit", operation)
				}
			}
		}
		if !seen {
			t.Fatalf("PKCS #11 %s row is absent", operation)
		}
	}
}
