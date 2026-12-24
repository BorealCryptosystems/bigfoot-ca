package capability_test

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCompositeX509ProfilesAndProviderGate(t *testing.T) {
	tests := []struct {
		profile composite.Profile
		name    string
		oid     string
	}{
		{composite.MLDSA44Ed25519, "id-MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39"},
		{composite.MLDSA65P256, "id-MLDSA65-ECDSA-P256-SHA512", "1.3.6.1.5.5.7.6.45"},
		{composite.MLDSA87P384, "id-MLDSA87-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.49"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name, err := test.profile.Name()
			if err != nil || name != test.name || !capability.IsComposite(name) {
				t.Fatalf("profile name mismatch: %q, %v", name, err)
			}
			oid, err := test.profile.OID()
			if err != nil || oid.String() != test.oid {
				t.Fatalf("profile OID mismatch: %v, %v", oid, err)
			}
			for _, provider := range []string{"softkms", "cloudkms"} {
				var unavailable *capability.Error
				err := capability.CheckX509Profile(name, provider)
				want := capability.ProviderUnknownCode
				if !mldsa.Supported {
					want = capability.ToolchainCode
				}
				if mldsa.Supported && provider == "softkms" {
					if err != nil {
						t.Fatalf("local composite profile refused: %v", err)
					}
					continue
				}
				if !errors.As(err, &unavailable) || unavailable.Code != want {
					t.Fatalf("provider %s: error = %v, want %s", provider, err, want)
				}
			}
		})
	}
	for _, name := range []string{
		"id-MLDSA44-Ed25519-SHA512 ",
		"id-MLDSA65-ECDSA-P521-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512x",
	} {
		if capability.IsComposite(name) {
			t.Fatalf("unrecognized alias accepted: %q", name)
		}
		var unknown *capability.Error
		if err := capability.CheckX509Profile(name, "softkms"); !errors.As(err, &unknown) || unknown.Code != capability.UnknownProfileCode {
			t.Fatalf("alias %q was not refused: %v", name, err)
		}
	}
}

func TestCompositeX509MatrixReportsLocalQualification(t *testing.T) {
	for _, entry := range capability.Current().Entries {
		if !capability.IsComposite(entry.Algorithm) || entry.Provider != "softkms" {
			continue
		}
		want := capability.Available
		reason := ""
		if !mldsa.Supported {
			want = capability.Unavailable
			reason = capability.ToolchainReason
		}
		p, err := composite.ProfileFromName(entry.Algorithm)
		if err != nil {
			t.Fatal(err)
		}
		if mldsa.Supported && !p.Available() {
			want, reason = capability.Unavailable, capability.BrainpoolReason
		}
		protocol := "x509"
		switch entry.Operation {
		case "acme.issue":
			protocol = "acme"
		case "key.generate", "sign", "verify":
			protocol = "local"
		case "x509.issue", "x509.renew", "x509.rekey", "x509.revoke":
		default:
			t.Fatalf("unexpected composite operation: %+v", entry)
		}
		if entry.Status != want || entry.Reason != reason || entry.MinimumGo != "1.27" ||
			entry.Provider != "softkms" || entry.Protocol != protocol {
			t.Fatalf("composite CA capability mismatch: %+v", entry)
		}
	}
}
