package capability

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestX509ProfileAdmissionAndRefusal(t *testing.T) {
	for _, profile := range []string{"", "classic"} {
		if err := CheckX509Profile(profile, "softkms"); err != nil {
			t.Fatalf("classic profile %q: %v", profile, err)
		}
	}
	for _, profile := range []string{"composite-ML-DSA-44", "ML-DSA-44 ", "ML-DSA-4", "ml-dsa-44", "CLASSIC"} {
		var capabilityErr *Error
		if err := CheckX509Profile(profile, "softkms"); !errors.As(err, &capabilityErr) ||
			capabilityErr.Code != UnknownProfileCode {
			t.Errorf("unknown profile %q was not rejected: %v", profile, err)
		}
	}
	for _, profile := range mldsaAlgorithms {
		err := CheckX509Profile(profile, "softkms")
		if mldsaCompiled {
			if err != nil {
				t.Errorf("Go 1.27 %s: %v", profile, err)
			}
			continue
		}
		var capabilityErr *Error
		if !errors.As(err, &capabilityErr) {
			t.Fatalf("%s did not return a capability error: %v", profile, err)
		}
		if !mldsaCompiled && (capabilityErr.Code != ToolchainCode || capabilityErr.Reason != ToolchainReason) {
			t.Errorf("Go 1.26 %s: %v", profile, err)
		}
	}
}

func TestProviderAndKeyGeneration(t *testing.T) {
	var capabilityErr *Error
	err := CheckKeyGeneration("ML-DSA-44", "softkms")
	if mldsaCompiled && err != nil {
		t.Fatalf("ML-DSA key generation should be available: %v", err)
	}
	if !mldsaCompiled && (!errors.As(err, &capabilityErr) || capabilityErr.Code != ToolchainCode) {
		t.Fatalf("stub key generation should refuse: %v", err)
	}
	if err := CheckKeyGeneration("composite-ML-DSA-44", "softkms"); !errors.As(err, &capabilityErr) || capabilityErr.Code != UnknownProfileCode {
		t.Fatalf("unknown key algorithm was not refused: %v", err)
	}
	err = CheckX509Profile("ML-DSA-44", "cloudkms")
	if !errors.As(err, &capabilityErr) {
		t.Fatalf("external provider did not return capability error: %v", err)
	}
	if mldsaCompiled && capabilityErr.Code != ProviderUnknownCode {
		t.Fatalf("external provider should remain unverified: %v", err)
	}
	if !mldsaCompiled && capabilityErr.Code != ToolchainCode {
		t.Fatalf("Go 1.26 must refuse before provider selection: %v", err)
	}
}

func TestCurrentMatrix(t *testing.T) {
	first := Current()
	if first.SchemaVersion != 1 || first.GoVersion == "" || len(first.Entries) == 0 {
		t.Fatalf("incomplete matrix: %+v", first)
	}
	seen := make(map[string]bool)
	for _, entry := range first.Entries {
		key := strings.Join([]string{entry.Algorithm, entry.Operation, entry.Protocol, entry.Provider}, "/")
		if seen[key] || entry.MinimumGo == "" || entry.Status == "" {
			t.Fatalf("duplicate or incomplete entry: %+v", entry)
		}
		seen[key] = true
		if entry.Status != Available && entry.Reason == "" {
			t.Fatalf("unavailable entry without reason: %+v", entry)
		}
		if entry.Algorithm == "ML-DSA-44" && entry.Operation == "key.generate" && entry.Provider == "softkms" {
			want := Unavailable
			if mldsaCompiled {
				want = Available
			}
			if entry.Status != want {
				t.Fatalf("compiled ML-DSA capability = %q, want %q", entry.Status, want)
			}
		}
		if IsMLDSA(entry.Algorithm) && entry.Provider == "softkms" &&
			(entry.Operation == "x509.issue" || entry.Operation == "x509.renew" ||
				entry.Operation == "x509.rekey" || entry.Operation == "x509.revoke" ||
				entry.Operation == "acme.issue" || entry.Operation == "tls.identity") {
			want := Unavailable
			if mldsaCompiled {
				want = Available
			}
			if entry.Status != want {
				t.Fatalf("%s %s status = %q, want %q", entry.Algorithm, entry.Operation, entry.Status, want)
			}
		}
		if IsMLDSA(entry.Algorithm) && entry.Provider == "softkms" &&
			entry.Operation == "ssh.issue" && entry.Status != Unavailable {
			t.Fatalf("unqualified protocol was announced: %+v", entry)
		}
	}
	var a, b bytes.Buffer
	if err := WriteJSON(&a); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("matrix JSON is not deterministic")
	}
}

func TestErrorIsSafeForHTTP(t *testing.T) {
	err := ToolchainUnavailable()
	if err.StatusCode() != 422 || err.Code != ToolchainCode ||
		err.Error() != "capability unavailable: "+ToolchainReason {
		t.Fatalf("unexpected refusal: %+v", err)
	}
	secret := "secret-token-prefix\n"
	unknown := CheckX509Profile(secret+strings.Repeat("x", 200), "softkms")
	if strings.Contains(unknown.Error(), "secret") ||
		unknown.Error() != "capability unavailable: unknown X.509 profile" {
		t.Fatalf("unsafe profile error: %q", unknown)
	}
	unknownKey := CheckKeyGeneration(secret, "softkms")
	if strings.Contains(unknownKey.Error(), "secret") ||
		unknownKey.Error() != "capability unavailable: unknown key algorithm" {
		t.Fatalf("unsafe key algorithm error: %q", unknownKey)
	}
}
