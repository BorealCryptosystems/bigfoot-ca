// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestParseInitOptionsSeparatesInspectionAndInitialization(t *testing.T) {
	if _, err := parseInitOptions([]string{"--config", "ca.json"}); err == nil {
		t.Fatal("SQL initialization accepted an active-service request")
	}
	parsed, err := parseInitOptions([]string{
		"--config", "ca.json", "--init-db-config", "init.json",
		"--inspect-target",
	})
	if err != nil || parsed.configPath != "ca.json" ||
		parsed.initDBPath != "init.json" || !parsed.inspectTarget {
		t.Fatalf("valid SQL target inspection options: %+v, %v", parsed, err)
	}
	if _, err := parseInitOptions([]string{
		"--config", "ca.json", "--init-db-config", "init.json",
		"--repair", "--offline-confirmed",
	}); err == nil {
		t.Fatal("unsupported SQL repair option was accepted")
	}
	if _, err := parseInitOptions([]string{
		"--config", "ca.json", "--init-db-config", "init.json",
		"--offline-confirmed",
	}); err == nil {
		t.Fatal("SQL initialization accepted missing principal and target binding")
	}
}
