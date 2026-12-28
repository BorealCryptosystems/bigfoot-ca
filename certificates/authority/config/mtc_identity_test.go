// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestMTCAuthorityUUIDConfiguration(t *testing.T) {
	const accepted = "32d0f199-6b80-43fa-a752-d425b8a6912e"
	cfg := &Config{
		Address:         "127.0.0.1:9000",
		AuthorityConfig: &AuthConfig{AuthorityID: accepted},
		MTC:             validMTCConfig(t),
		DB:              &db.Config{Type: "bbolt", DataSource: "authority.db"},
	}
	if err := cfg.ValidateX509Profile(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "00000000-0000-0000-0000-000000000000", "32D0F199-6B80-43FA-A752-D425B8A6912E", "32d0f1996b8043faa752d425b8a6912e", "urn:uuid:" + accepted, "not-an-authority-uuid"} {
		t.Run("reject-"+id, func(t *testing.T) {
			cfg.AuthorityConfig.AuthorityID = id
			if err := cfg.ValidateX509Profile(); err == nil {
				t.Fatal("invalid logical MTC authority UUID accepted")
			}
		})
	}
	cfg.AuthorityConfig = nil
	if err := cfg.ValidateX509Profile(); err == nil {
		t.Fatal("MTC without logical authority accepted")
	}
	cfg.MTC = nil
	if err := cfg.ValidateX509Profile(); err != nil {
		t.Fatalf("classic configuration changed: %v", err)
	}
}
