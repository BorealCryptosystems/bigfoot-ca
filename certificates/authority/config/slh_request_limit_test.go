// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSLHRequestLimit(t *testing.T) {
	configuration := &Config{AuthorityConfig: &AuthConfig{}}
	if got := configuration.MaxSLHRequestBytes(); got != DefaultSLHRequestLimitBytes {
		t.Fatalf("default = %d", got)
	}
	custom := int64(256 << 10)
	configuration.AuthorityConfig.SLHRequestLimitBytes = &custom
	if got := configuration.MaxSLHRequestBytes(); got != custom {
		t.Fatalf("configured = %d", got)
	}
	zero := int64(0)
	configuration.AuthorityConfig.SLHRequestLimitBytes = &zero
	if err := configuration.ValidateX509Profile(); err == nil ||
		!strings.Contains(err.Error(), "authority.slhRequestLimitBytes") {
		t.Fatal("zero request limit accepted")
	}
	path := filepath.Join(t.TempDir(), "ca.json")
	if err := os.WriteFile(path,
		[]byte(`{"authority":{"x509Profile":"classic","slhRequestLimitBytes":262144}}`),
		0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.MaxSLHRequestBytes(); got != custom {
		t.Fatalf("loaded limit = %d", got)
	}
}
