package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type capabilityMatrix struct {
	SchemaVersion int    `json:"schemaVersion"`
	GoVersion     string `json:"goVersion"`
	Entries       []struct {
		Algorithm string `json:"algorithm"`
		Operation string `json:"operation"`
		Protocol  string `json:"protocol"`
		Provider  string `json:"provider"`
		Status    string `json:"status"`
		Reason    string `json:"reason"`
	} `json:"entries"`
	Features []struct {
		Name          string `json:"name"`
		Algorithm     string `json:"algorithm"`
		Build         string `json:"build"`
		Availability  string `json:"availability"`
		Qualification string `json:"qualification"`
	} `json:"features"`
}

func checkSLHTLS(t *testing.T, matrix capabilityMatrix) {
	t.Helper()
	expected := make(map[string]string)
	for _, family := range []string{"SHA2", "SHAKE"} {
		for _, variant := range []string{"128s", "128f", "192s", "192f", "256s", "256f"} {
			name := "SLH-DSA-" + family + "-" + variant
			expected[name] = "available"
			expected["Hash"+name] = "unavailable"
		}
	}
	for _, entry := range matrix.Entries {
		if entry.Operation != "tls.identity" || entry.Provider != "softkms" ||
			!strings.Contains(entry.Algorithm, "SLH-DSA-") {
			continue
		}
		want, ok := expected[entry.Algorithm]
		if !ok || entry.Protocol != "tls" || entry.Status != want ||
			(entry.Reason == "") != (want == "available") {
			t.Fatalf("unexpected SLH-DSA TLS identity: %+v", entry)
		}
		delete(expected, entry.Algorithm)
	}
	if len(expected) != 0 {
		t.Fatalf("missing TLS identities: %v", expected)
	}
}

func TestCapabilityMatrixAndStartupRefusals(t *testing.T) {
	stepBin, caBin := os.Getenv("BIGFOOT_CLI_BIN"), os.Getenv("BIGFOOT_CA_BIN")
	if stepBin == "" || caBin == "" {
		t.Fatal("binary paths are required")
	}
	dir := t.TempDir()
	env := append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "step"),
		"TEMP="+dir, "TMP="+dir)
	stepJSON := run(t, env, stepBin, "bigfoot capabilities", "capabilities")
	caJSON := run(t, env, caBin, "bigfoot-ca capabilities", "capabilities")
	if !bytes.Equal(stepJSON, caJSON) {
		t.Fatal("CLI and CA capability matrices differ")
	}
	var matrix capabilityMatrix
	if err := json.Unmarshal(stepJSON, &matrix); err != nil {
		t.Fatal(err)
	}
	if matrix.SchemaVersion != 1 || len(matrix.Entries) == 0 {
		t.Fatal("capability matrix is empty or has an unknown schema")
	}
	if !strings.HasPrefix(matrix.GoVersion, "go1.27.5") {
		t.Fatalf("unexpected compiler version %q", matrix.GoVersion)
	}
	if len(matrix.Features) == 0 {
		t.Fatal("feature summary missing from both binaries")
	}
	for _, feature := range matrix.Features {
		if feature.Qualification != "not_verified" {
			t.Fatalf("binary claimed provider qualification without runtime evidence: %+v", feature)
		}
		if feature.Build == "disabled" && feature.Availability != "unavailable" {
			t.Fatalf("disabled feature advertised as usable: %+v", feature)
		}
	}
	checkSLHTLS(t, matrix)
	var foundPrimitive, foundIssuance, foundTLS bool
	for _, entry := range matrix.Entries {
		if entry.Algorithm != "ML-DSA-44" || entry.Provider != "softkms" {
			continue
		}
		if entry.Operation == "key.generate" && entry.Protocol == "local" {
			foundPrimitive = true
			if entry.Status != "available" {
				t.Fatalf("ML-DSA primitive status %q disagrees with %s", entry.Status, matrix.GoVersion)
			}
		}
		if entry.Operation == "x509.issue" && entry.Protocol == "x509" {
			foundIssuance = true
			if entry.Status != "available" {
				t.Fatalf("CA issuance status: %+v", entry)
			}
		}
		if entry.Operation == "tls.identity" && entry.Protocol == "tls" {
			foundTLS = true
			if entry.Status != "available" {
				t.Fatalf("TLS identity status: %+v", entry)
			}
		}
	}
	if !foundPrimitive || !foundIssuance || !foundTLS {
		t.Fatal("ML-DSA primitive, CA issuance or TLS identity entry missing")
	}
	compositeProfiles := []string{
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
	}
	compositeOperations := []string{"x509.issue", "x509.renew", "x509.rekey", "x509.revoke"}
	for _, profile := range compositeProfiles {
		for _, operation := range compositeOperations {
			count := 0
			for _, entry := range matrix.Entries {
				if entry.Algorithm != profile || entry.Operation != operation ||
					entry.Provider != "softkms" || entry.Protocol != "x509" {
					continue
				}
				count++
				if entry.Status != "available" || entry.Reason != "" {
					t.Fatalf("composite capability %s %s: %+v", profile, operation, entry)
				}
			}
			if count != 1 {
				t.Fatalf("composite capability %s %s has %d entries", profile, operation, count)
			}
		}
	}
	t.Log("real CLI and CA capability matrices agree")

	for _, profile := range []string{"composite-ML-DSA-44", "ml-dsa-44", "ML-DSA-44 ", "ML-DSA-4"} {
		config := writeCapabilityConfig(t, dir, profile, "")
		runExpectFailure(t, env, caBin, "CA startup with unknown profile", "unknown X.509 profile", config)
	}
	providerConfig := writeCapabilityConfig(t, dir, "ML-DSA-44", "cloudkms")
	providerReason := "key provider has not been verified for ML-DSA"
	runExpectFailure(t, env, caBin, "CA startup with unverified KMS", providerReason, providerConfig)
	for _, profile := range compositeProfiles {
		config := writeCapabilityConfig(t, dir, profile, "cloudkms")
		pidfile := filepath.Join(dir, profile+"-kms.pid")
		runExpectFailure(t, env, caBin, "composite CA with unverified KMS", providerReason,
			config, "--pidfile="+pidfile)
		if _, err := os.Stat(pidfile); !os.IsNotExist(err) {
			t.Fatalf("unverified composite KMS wrote a PID file: %v", err)
		}
		malformed := filepath.Join(dir, profile+"-malformed-kms.json")
		data := []byte(`{"authority":{"x509Profile":"` + profile + `"},"kms":{"type":123}}`)
		if err := os.WriteFile(malformed, data, 0600); err != nil {
			t.Fatal(err)
		}
		runExpectFailure(t, env, caBin, "composite CA with malformed KMS", "error parsing", malformed)
	}

	pub, priv := filepath.Join(dir, "mldsa.pub"), filepath.Join(dir, "mldsa.key")
	run(t, env, stepBin, "real ML-DSA key generation", "crypto", "keypair",
		pub, priv, "--kty=ML-DSA-44", "--no-password", "--insecure")
	for _, path := range []string{pub, priv} {
		if info, err := os.Stat(path); err != nil || info.Size() == 0 {
			t.Fatalf("ML-DSA key was not written: %s, %v", path, err)
		}
	}
	tokenConfig := writeCapabilityConfig(t, dir, "composite-ML-DSA-44", "")
	tokenPID := filepath.Join(dir, "linked-ra.pid")
	runExpectFailure(t, env, caBin, "linked RA must not bypass profile refusal", "unknown X.509 profile",
		tokenConfig, "--token=not-a-real-token", "--pidfile="+tokenPID)
	if _, err := os.Stat(tokenPID); !os.IsNotExist(err) {
		t.Fatalf("linked RA fallback wrote a PID file: %v", err)
	}
	malformedConfig := filepath.Join(dir, "malformed.json")
	if err := os.WriteFile(malformedConfig, []byte(`{"authority":`), 0600); err != nil {
		t.Fatal(err)
	}
	runExpectFailure(t, env, caBin, "linked RA must refuse malformed local configuration",
		"error parsing", malformedConfig, "--token=not-a-real-token")
}

func writeCapabilityConfig(t *testing.T, dir, profile, provider string) string {
	t.Helper()
	name := strings.ReplaceAll(profile, " ", "_")
	if provider != "" {
		name += "-" + provider
	}
	path := filepath.Join(dir, name+".json")
	config := map[string]any{"authority": map[string]any{"x509Profile": profile}}
	if provider != "" {
		config["kms"] = map[string]string{"type": provider}
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
