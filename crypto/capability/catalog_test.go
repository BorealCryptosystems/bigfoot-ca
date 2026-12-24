// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestStaticFeatureState(t *testing.T) {
	for _, f := range capability.Current().Features {
		if !f.Recognized || f.Activation != "unknown" || f.Qualification != capability.NotVerified || len(f.QualifiedWith) != 0 {
			t.Errorf("%s/%s: static report must distinguish recognition, activation and qualification", f.Name, f.Algorithm)
		}
		switch f.Build {
		case "compiled":
			if f.Availability != "conditional" || f.Reason != "" {
				t.Errorf("incorrectly advertised compiled operation: %+v", f)
			}
		case "disabled":
			if f.Availability != capability.Unavailable || f.Reason == "" {
				t.Errorf("missing disabled reason: %+v", f)
			}
		default:
			t.Errorf("unknown build state: %+v", f)
		}
		if f.Name == "acme.issue" && (!strings.Contains(f.Conditions, "subject") || !strings.Contains(f.Conditions, "issuer")) {
			t.Errorf("ACME must check subject and issuer independently: %+v", f)
		}
	}
}

func TestLocalProfileEntryCoverage(t *testing.T) {
	type key struct{ algorithm, operation, protocol, provider string }
	entries := make(map[key]capability.Entry)
	for _, e := range capability.Current().Entries {
		entries[key{e.Algorithm, e.Operation, e.Protocol, e.Provider}] = e
	}
	check := func(k key, status string) {
		t.Helper()
		e, ok := entries[k]
		if !ok || e.Status != status || (e.Status != capability.Available && e.Reason == "") {
			t.Errorf("want %s for %+v, got %+v", status, k, e)
		}
	}
	status := func(enabled bool) string {
		if enabled {
			return capability.Available
		}
		return capability.Unavailable
	}
	for _, p := range composite.Profiles() {
		name, err := p.Name()
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range []string{"key.generate", "sign", "verify"} {
			check(key{name, op, "local", "softkms"}, status(p.Available()))
		}
		want := capability.Unavailable
		if capability.CheckX509Profile(name, "pkcs11") == nil {
			want = capability.NotVerified
		}
		check(key{name, "x509.issue", "x509", "pkcs11"}, want)
	}
	kems := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, p := range compositekem.Profiles() {
		kems = append(kems, mlkem.Profile(p))
	}
	for _, p := range kems {
		for _, op := range []string{"key.generate", "kem.encapsulate", "kem.decapsulate", "acme.pop"} {
			protocol := "local"
			if op == "acme.pop" {
				protocol = "acme"
			}
			check(key{string(p), op, protocol, "softkms"}, status(p.Available()))
		}
		for k := range entries {
			if k.algorithm == string(p) && (k.operation == "sign" || k.operation == "x509.issue" || k.operation == "tls.identity") {
				t.Errorf("KEM advertised as a signature key: %+v", k)
			}
		}
	}
	for _, name := range []string{"ssh-mldsa44-ed25519", "ssh-mldsa87-p384"} {
		check(key{name, "ssh.revoke", "ssh", "softkms"}, capability.Available)
	}
}
