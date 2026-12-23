// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestExclusiveSQLAdminOptions(t *testing.T) {
	base := []string{"--config", "ca.json", "--init-db-config", "init.json", "--enable-exclusive-admin"}
	offline := append([]string{}, base...)
	offline = append(offline, "--offline-confirmed", "--init-principal", "initializer",
		"--service-principal", "service", "--expected-target-sha256", strings.Repeat("a", 64))
	if parsed, err := parseInitOptions(offline); err != nil || !parsed.enableExclusiveAdmin {
		t.Fatal("valid offline administration request refused")
	}
	for _, args := range [][]string{
		base,
		append(base, "--inspect-target"),
		append(offline, "--store", "view"),
		append(offline, "--view-domain-id", strings.Repeat("a", 64)),
		append(offline, "--enable-exclusive-admin"),
	} {
		if _, err := parseInitOptions(args); err == nil {
			t.Fatal("invalid offline administration request accepted")
		}
	}
}
