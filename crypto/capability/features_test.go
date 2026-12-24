// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestFeatureBuildAndQualificationBoundaries(t *testing.T) {
	matrix := Current()
	seen := make(map[string]Feature)
	for _, feature := range matrix.Features {
		key := feature.Name + "/" + feature.Algorithm + "/" + feature.Provider
		if _, duplicate := seen[key]; duplicate {
			t.Fatalf("duplicate feature %s", key)
		}
		seen[key] = feature
		if feature.Implementation != "implemented" || feature.Qualification != NotVerified ||
			feature.Conditions == "" || len(feature.QualifiedWith) != 0 {
			t.Fatalf("unsubstantiated feature: %+v", feature)
		}
		if feature.Build == "disabled" && feature.Availability != Unavailable {
			t.Fatalf("disabled feature advertised as usable: %+v", feature)
		}
		if strings.Contains(strings.ToLower(feature.Conditions+feature.Reason), "pin=") {
			t.Fatalf("feature metadata contains a credential: %+v", feature)
		}
	}
	for _, name := range []string{
		"x509.classic", "acme.pop", "mlkem.key.generate", "jose.sign", "ssh.revoke",
		"mtc.standalone", "mtc.landmark-relative", "mtc.cosign",
		"mtc.validate", "ldp.distribute", "tls.hybrid", "tls.mtls",
	} {
		found := false
		for _, feature := range matrix.Features {
			found = found || feature.Name == name
		}
		if !found {
			t.Fatalf("missing feature %q", name)
		}
	}
	for _, group := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
		f, ok := seen["tls.hybrid/"+group+"/local"]
		if !ok || !f.Recognized || f.Activation != "unknown" || f.Availability != "conditional" || f.Build != "compiled" || f.Role != "key_exchange" {
			t.Fatalf("hybrid group not described accurately: %s", group)
		}
	}
	tls, ok := seen["tls.identity/SLH-DSA/softkms"]
	if !ok || tls.Maturity != "experimental" || tls.Availability != "conditional" ||
		tls.Build != "compiled" || !strings.Contains(tls.Conditions, "pure SLH-DSA") {
		t.Fatalf("SLH-DSA TLS scope = %+v", tls)
	}
	slhProfiles := make(map[string]bool)
	for _, feature := range matrix.Features {
		if feature.Name == "slh.sign" {
			slhProfiles[feature.Algorithm] = true
		}
	}
	for _, feature := range matrix.Features {
		if feature.Provider != "pkcs11" {
			continue
		}
		if feature.Build != compiledPKCS11() || feature.Availability != conditionalPKCS11() ||
			len(feature.QualifiedWith) != 0 {
			t.Fatalf("PKCS #11 build or qualification disagreement: %+v", feature)
		}
	}
	if len(slhProfiles) != 24 {
		t.Fatalf("SLH feature profiles = %d, want 24", len(slhProfiles))
	}
	for _, profile := range slhdsa.Profiles() {
		if !slhProfiles[profile.String()] {
			t.Fatalf("missing SLH profile %s", profile)
		}
	}
	for _, feature := range matrix.Features {
		if feature.Name != "jose.sign" && feature.Name != "ssh.revoke" &&
			!strings.HasPrefix(feature.Name, "mtc.") && feature.Name != "ldp.distribute" {
			continue
		}
		if feature.Build != compiledMLDSA() || feature.Availability != conditionalMLDSA() {
			t.Fatalf("ML-DSA build flag disagreement: %+v", feature)
		}
	}
	data, err := json.Marshal(matrix)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		SchemaVersion int       `json:"schemaVersion"`
		Features      []Feature `json:"features"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != 1 || len(decoded.Features) != len(matrix.Features) {
		t.Fatal("additive JSON features changed the version 1 contract")
	}
}
