package capability_test

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
)

func TestCompositeOperationMetadata(t *testing.T) {
	features := capability.Current().Features
	check := func(name string, compiled bool, ops map[string]string) {
		t.Helper()
		for _, item := range features {
			if item.Algorithm != name {
				continue
			}
			role, ok := ops[item.Name]
			if !ok || role != item.Role || !item.Recognized || item.Provider != "softkms" ||
				item.Qualification != capability.NotVerified || item.Activation != "unknown" ||
				item.Conditions == "" || len(item.QualifiedWith) != 0 {
				t.Fatalf("wrong operation metadata: %+v", item)
			}
			if compiled && (item.Build != "compiled" || item.Availability != "conditional") ||
				!compiled && (item.Build != "disabled" || item.Availability != capability.Unavailable || item.Reason == "") {
				t.Fatalf("incorrect build metadata: %+v", item)
			}
			delete(ops, item.Name)
		}
		if len(ops) != 0 {
			t.Fatalf("missing operations %s: %v", name, ops)
		}
	}
	if len(composite.Profiles()) != 18 || len(compositekem.Profiles()) != 12 {
		t.Fatal("incomplete registry")
	}
	for _, p := range composite.Profiles() {
		name, err := p.Name()
		if err != nil || !capability.IsComposite(name) {
			t.Fatal("missing signature name", p)
		}
		if ok := capability.CheckX509Profile(name, "softkms") == nil; ok != p.Available() {
			t.Fatalf("wrong admission %s", name)
		}
		if p != composite.MLDSA44Ed25519 && p != composite.MLDSA65P256 && p != composite.MLDSA87P384 && capability.CheckX509Profile(name, "pkcs11") == nil {
			t.Fatalf("inferred token support from software profile %s", name)
		}
		check(name, p.Available(), map[string]string{
			"key.generate": "signature", "sign": "signature", "verify": "signature",
			"x509.issue": "issuer", "x509.csr": "subject",
			"x509.renew": "subject", "x509.rekey": "subject", "acme.csr": "subject",
		})
	}
	for _, p := range compositekem.Profiles() {
		if capability.IsComposite(string(p)) || capability.CheckX509Profile(string(p), "softkms") == nil {
			t.Fatal("KEM accepted as a signing key")
		}
		check(string(p), p.Available(), map[string]string{
			"key.generate": "subject", "kem.encapsulate": "issuer",
			"kem.decapsulate": "subject", "acme.pop": "subject",
		})
	}
}
