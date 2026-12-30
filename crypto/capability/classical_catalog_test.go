// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func TestClassicalSoftwareIssuanceCatalog(t *testing.T) {
	want := map[string]bool{"ECDSA-P256": false, "RSA-3072": false, "Ed25519": false}
	for _, entry := range capability.Current().Entries {
		if _, ok := want[entry.Algorithm]; !ok || entry.Operation != "x509.issue" {
			continue
		}
		if entry.Provider != "softkms" {
			if entry.Status == capability.Available {
				t.Errorf("software evidence attributed to another provider: %+v", entry)
			}
			continue
		}
		if want[entry.Algorithm] || entry.Protocol != "x509" || entry.Status != capability.Available {
			t.Errorf("inconsistent software issuance entry: %+v", entry)
		}
		want[entry.Algorithm] = true
	}
	for algorithm, found := range want {
		if !found {
			t.Errorf("missing software X.509 issuance: %s", algorithm)
		}
	}
}
