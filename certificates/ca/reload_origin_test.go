// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
)

func TestReloadRejectsPublicOriginChangeAfterConfigPointerMutation(t *testing.T) {
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(encoded), cfg.ACMEPublicURL,
		"https://other.example.test", 1)
	path := filepath.Join(t.TempDir(), "ca.json")
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	instance, err := New(cfg, WithConfigFile(path), WithQuiet(true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Stop() })
	// The caller still owns cfg; mutating it must not weaken the active policy.
	cfg.ACMEPublicURL = "https://other.example.test"
	if err := instance.Reload(); err == nil ||
		!strings.Contains(err.Error(), "ACME public origin change requires restart") {
		t.Fatalf("active ACME origin replaced after caller mutation: %v", err)
	}
}
