// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestCompositeCertificateVerifyUnavailable(t *testing.T) {
	profiles := composite.Profiles()
	if len(profiles) != 18 {
		t.Fatalf("expected 18 composite signature profiles, got %d", len(profiles))
	}
	for _, profile := range profiles {
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			for _, field := range []struct {
				template string
				reason   string
			}{
				{`"serverSignatureAlgorithms":["ML-DSA-87",%q]`, "tls.serverSignatureAlgorithms"},
				{`"clientAuth":{"mode":"requireAndVerify","signatureAlgorithms":["ML-DSA-87",%q]}`, "tls.clientAuth.signatureAlgorithms"},
			} {
				// A supported hybrid key exchange cannot authorize a composite signature.
				raw := fmt.Sprintf(`{"tls":{"minVersion":1.3,"supportedGroups":["X25519MLKEM768"],%s}}`, fmt.Sprintf(field.template, name))
				if _, err := ParseConfigurationBytes([]byte(raw), "listener.json"); err == nil || !strings.Contains(err.Error(), field.reason+" at index 1") {
					t.Fatalf("missing refusal for %s: %v", field.reason, err)
				}
			}
		})
	}
}
