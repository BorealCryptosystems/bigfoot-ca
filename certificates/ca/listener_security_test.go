// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestListenerTLSSnapshot(t *testing.T) {
	cfg := config.Config{TLS: &config.TLSOptions{SupportedGroups: []string{"X25519"}}}
	policy, err := cfg.ResolveListenerTLS()
	if err != nil {
		t.Fatal(err)
	}
	active := snapshotListenerSecurity(cfg.TLS, policy)
	explicit := config.DefaultTLSOptions
	if !reflect.DeepEqual(active, snapshotListenerSecurity(&explicit, policy)) {
		t.Fatal("an omitted default caused a spurious reload refusal")
	}
	cfg.TLS.SupportedGroups[0] = "CurveP384"
	next, err := cfg.ResolveListenerTLS()
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(active, snapshotListenerSecurity(cfg.TLS, next)) {
		t.Fatal("active group policy followed the caller's configuration")
	}
}

func TestListenerTLSReloadRejectsRemovalAfterMutation(t *testing.T) {
	cfg, err := config.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.TLS.SupportedGroups = []string{"SecP384r1MLKEM1024"}
	instance, err := New(cfg, WithConfigFile(path), WithQuiet(true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := instance.Stop(); err != nil {
			t.Error(err)
		}
	})
	cfg.TLS.SupportedGroups = nil
	if err := instance.Reload(); err == nil || !strings.Contains(err.Error(), "changing explicit TLS policy requires restart") {
		t.Fatalf("active group restriction was lost on reload: %v", err)
	}
}
