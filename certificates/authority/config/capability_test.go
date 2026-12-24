package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cas "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	kms "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestLoadConfigurationProfileAdmissionAndRefusal(t *testing.T) {
	tests := []struct {
		name, profile, wantCode string
	}{
		{"unknown-composite", "composite-ML-DSA-44", capability.UnknownProfileCode},
		{"wrong-case", "ml-dsa-44", capability.UnknownProfileCode},
		{"trailing-space", "ML-DSA-44 ", capability.UnknownProfileCode},
		{"ML-DSA-44", "ML-DSA-44", capability.ToolchainCode},
		{"ML-DSA-65", "ML-DSA-65", capability.ToolchainCode},
		{"ML-DSA-87", "ML-DSA-87", capability.ToolchainCode},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ca.json")
			data := []byte(`{"authority":{"x509Profile":"` + tc.profile + `"}}`)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadConfiguration(path)
			if mldsa.Supported && capability.IsMLDSA(tc.profile) {
				if err != nil || loaded.AuthorityConfig.X509Profile != tc.profile {
					t.Fatalf("local profile %s: %v", tc.profile, err)
				}
				return
			}
			var capabilityErr *capability.Error
			if !errors.As(err, &capabilityErr) || capabilityErr.Code != tc.wantCode {
				t.Fatalf("refusal = %v, want code %s", err, tc.wantCode)
			}
		})
	}
}

func TestCapabilityCheckPrecedesSkipValidation(t *testing.T) {
	cfg := &Config{SkipValidation: true,
		AuthorityConfig: &AuthConfig{X509Profile: "ML-DSA-44"}}
	if err := cfg.Validate(); mldsa.Supported && err != nil {
		t.Fatalf("local profile was refused: %v", err)
	} else if !mldsa.Supported {
		var capabilityErr *capability.Error
		if !errors.As(err, &capabilityErr) || capabilityErr.Code != capability.ToolchainCode {
			t.Fatalf("SkipValidation bypassed toolchain check: %v", err)
		}
	}
	cfg.AuthorityConfig.X509Profile = "unknown"
	var capabilityErr *capability.Error
	if err := cfg.Validate(); !errors.As(err, &capabilityErr) || capabilityErr.Code != capability.UnknownProfileCode {
		t.Fatalf("SkipValidation bypassed unknown profile check: %v", err)
	}
	cfg.AuthorityConfig.X509Profile = "classic"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("classic SkipValidation changed: %v", err)
	}
}

func TestLoadConfigurationPreservesClassicDefault(t *testing.T) {
	for _, input := range []string{
		`{"authority":{}}`,
		`{"authority":{"x509Profile":"classic"}}`,
	} {
		path := filepath.Join(t.TempDir(), "ca.json")
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfiguration(path); err != nil {
			t.Fatalf("classic configuration %s changed: %v", input, err)
		}
	}
}

func TestLoadConfigurationRejectsNonTextProfile(t *testing.T) {
	for _, input := range []string{
		`{"authority":{"x509Profile":42}}`,
		`{"authority":{"x509Profile":null}}`,
		`{"authority":{"x509Profile":""}}`,
		`{"authority":{"X509Profile":null}}`,
		`{"authority":{"x509Profile":"ML-DSA-44","x509Profile":"classic"}}`,
		`{"authority":{"x509Profile":"ML-DSA-44"},"authority":{"x509Profile":"classic"}}`,
		`{"authority":{"x509Profile":"classic"}} {"authority":{"x509Profile":"ML-DSA-44"}}`,
	} {
		path := filepath.Join(t.TempDir(), "ca.json")
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		var capabilityErr *capability.Error
		if _, err := LoadConfiguration(path); !errors.As(err, &capabilityErr) ||
			capabilityErr.Code != capability.InvalidProfileCode {
			t.Errorf("invalid profile input accepted or misclassified: %s: %v", input, err)
		}
	}
}

func TestLoadConfigurationAcceptsLargeClassicJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	data := []byte(`{"authority":{"x509Profile":"classic"}}`)
	data = append(data, bytes.Repeat([]byte{' '}, (17<<20)-len(data))...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfiguration(path); err != nil {
		t.Fatalf("large classic configuration was refused: %v", err)
	}
}

func TestCompositeProviderSelectionDiagnostics(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("requires Go 1.27")
	}
	const marker = "untrusted-path-or-option"
	for _, tc := range []struct {
		name string
		opts *kms.Options
		ref  string
		want string
	}{
		{"missing-type", nil, "softkms:composite=" + marker, "requires kms.type=softkms"},
		{"additional-options", &kms.Options{Type: kms.SoftKMS, URI: marker}, marker, "without additional provider options"},
		{"local-key", &kms.Options{Type: kms.SoftKMS}, marker, "canonical softkms:composite"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{AuthorityConfig: &AuthConfig{X509Profile: "id-MLDSA44-Ed25519-SHA512"}, KMS: tc.opts, IntermediateKey: tc.ref}
			err := cfg.ValidateX509Profile()
			var refusal *capability.Error
			if !errors.As(err, &refusal) || refusal.Code != capability.ProviderUnknownCode || !strings.Contains(refusal.Reason, tc.want) || strings.Contains(err.Error(), marker) {
				t.Fatal("missing or unsafe composite provider diagnostic")
			}
		})
	}
}

func TestProfileProviderErrorHidesURI(t *testing.T) {
	const secret = "private-pin-marker"
	cfg := &Config{AuthorityConfig: &AuthConfig{X509Profile: "ML-DSA-65"},
		KMS: &kms.Options{URI: "invalid://bad%zz;pin-value=" + secret}}
	err := cfg.ValidateX509Profile()
	var capabilityErr *capability.Error
	if !errors.As(err, &capabilityErr) || capabilityErr.Code != capability.ProviderUnknownCode ||
		capabilityErr.Reason != capability.KeyProviderReason {
		t.Fatalf("provider refusal = %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), cfg.KMS.URI) {
		t.Fatal("provider refusal exposed the URI")
	}
}

func TestProfileRejectsUnqualifiedCAS(t *testing.T) {
	cfg := &Config{
		SkipValidation: true,
		AuthorityConfig: &AuthConfig{
			X509Profile: "ML-DSA-44",
			Options:     &cas.Options{Type: cas.StepCAS},
		},
	}
	err := cfg.Validate()
	var capabilityErr *capability.Error
	want := capability.ProviderUnknownCode
	if !mldsa.Supported {
		want = capability.ToolchainCode
	}
	if !errors.As(err, &capabilityErr) || capabilityErr.Code != want {
		t.Fatalf("unqualified CA service refusal = %v, want %s", err, want)
	}
}

func TestSaveAndCommitLargeConfigurationRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	password := strings.Repeat("x", 17<<20)
	classic := &Config{Password: password, AuthorityConfig: &AuthConfig{X509Profile: "classic"}}
	if err := classic.Save(path); err != nil {
		t.Fatalf("large Save failed: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() <= 16<<20 {
		t.Fatalf("saved configuration did not contain the large payload: %v, %v", info, err)
	}
	loaded, err := LoadConfiguration(path)
	if err != nil || loaded.Password != password {
		t.Fatalf("large configuration did not load intact: %v", err)
	}
	if err := loaded.Commit(); err != nil {
		t.Fatalf("large Commit failed: %v", err)
	}
	reloaded, err := LoadConfiguration(path)
	if err != nil || reloaded.Password != password {
		t.Fatalf("committed large configuration did not load intact: %v", err)
	}
}

func TestConfigurationFileLimitCalculation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	// The round-trip fixture uses a 17 MiB password. Measure its JSON
	// framing with one byte, then account for the remaining unescaped bytes.
	c := &Config{Password: "x", AuthorityConfig: &AuthConfig{X509Profile: "classic"}}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	const mib = 1 << 20
	largestTestedBytes := (17 << 20) + int(info.Size()) - 1
	roundedMiB := (largestTestedBytes + mib - 1) / mib
	t.Logf("largest serialized test configuration: %d bytes; rounded: %d MiB; doubled limit: %d bytes",
		largestTestedBytes, roundedMiB, MaxConfigurationFileSize)
	if roundedMiB != 18 || MaxConfigurationFileSize != 2*roundedMiB*mib {
		t.Fatalf("limit calculation: largest tested=%d, rounded MiB=%d, limit=%d",
			largestTestedBytes, roundedMiB, MaxConfigurationFileSize)
	}
}

func TestLoadConfigurationSizeBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	base := []byte(`{"authority":{"x509Profile":"classic"}}`)
	data := make([]byte, MaxConfigurationFileSize+1)
	copy(data, base)
	for i := len(base); i < len(data); i++ {
		data[i] = ' '
	}
	if err := os.WriteFile(path, data[:MaxConfigurationFileSize], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfiguration(path); err != nil {
		t.Fatalf("configuration at the limit was refused: %v", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfiguration(path); !errors.Is(err, ErrConfigurationTooLarge) {
		t.Fatalf("configuration above the limit: %v", err)
	}
}

func TestSaveAndCommitAtSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	c := &Config{Password: "x", AuthorityConfig: &AuthConfig{X509Profile: "classic"}}
	c.Init()
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	base, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Password = strings.Repeat("x", MaxConfigurationFileSize-int(base.Size())+1)
	if err := c.Save(path); err != nil {
		t.Fatalf("Save at limit: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != MaxConfigurationFileSize {
		t.Fatalf("saved size at limit: %v, %v", info, err)
	}
	loaded, err := LoadConfiguration(path)
	if err != nil || loaded.Password != c.Password {
		t.Fatalf("Load at limit: %v", err)
	}
	if err := loaded.Commit(); err != nil {
		t.Fatalf("Commit at limit: %v", err)
	}
	info, err = os.Stat(path)
	if err != nil || info.Size() != MaxConfigurationFileSize {
		t.Fatalf("committed size at limit: %v, %v", info, err)
	}
}

func TestSaveAndCommitSizeLimitPreserveFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	c := &Config{AuthorityConfig: &AuthConfig{X509Profile: "classic"}}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded.Password = strings.Repeat("x", MaxConfigurationFileSize)
	if err := loaded.Commit(); !errors.Is(err, ErrConfigurationTooLarge) {
		t.Fatalf("oversized Commit: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("oversized Commit changed the original file: %v", err)
	}
	other := filepath.Join(t.TempDir(), "oversized.json")
	if err := loaded.Save(other); !errors.Is(err, ErrConfigurationTooLarge) {
		t.Fatalf("oversized Save: %v", err)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatalf("oversized Save created a file: %v", err)
	}
}

func TestLoadedNearLimitPreservesFileWhenCommitTooLarge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	prefix := []byte(`{"password":"`)
	suffix := []byte(`","authority":{"x509Profile":"classic"}}`)
	passwordLength := MaxConfigurationFileSize - len(prefix) - len(suffix)
	data := make([]byte, 0, MaxConfigurationFileSize)
	data = append(data, prefix...)
	data = append(data, bytes.Repeat([]byte{'x'}, passwordLength)...)
	data = append(data, suffix...)
	if len(data) != MaxConfigurationFileSize {
		t.Fatalf("test configuration size = %d", len(data))
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfiguration(path)
	if err != nil {
		t.Fatalf("Load at limit: %v", err)
	}
	if err := loaded.Commit(); !errors.Is(err, ErrConfigurationTooLarge) {
		t.Fatalf("Commit after default initialization: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, after) {
		t.Fatalf("rejected Commit changed the file: %v", err)
	}
}
