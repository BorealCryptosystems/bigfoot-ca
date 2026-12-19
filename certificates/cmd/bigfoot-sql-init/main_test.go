// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestParseInitOptionsRequiresOfflineConfirmation(t *testing.T) {
	if _, err := parseInitOptions([]string{"--config", "ca.json"}); err == nil {
		t.Fatal("SQL initialization accepted an active-service request")
	}
	parsed, err := parseInitOptions([]string{
		"--config", "ca.json", "--offline-confirmed",
	})
	if err != nil || parsed.configPath != "ca.json" ||
		!parsed.offlineConfirmed {
		t.Fatalf("valid SQL initialization options: %+v, %v", parsed, err)
	}
	if _, err := parseInitOptions([]string{
		"--config", "ca.json", "--repair",
	}); err == nil {
		t.Fatal("SQL repair accepted an active-service request")
	}
	parsed, err = parseInitOptions([]string{
		"--config", "ca.json", "--offline-confirmed", "--repair",
	})
	if err != nil || !parsed.repair {
		t.Fatalf("valid SQL repair options: %+v, %v", parsed, err)
	}
}
