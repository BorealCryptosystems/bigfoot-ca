// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestStoreDriverConfiguration(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2", "mysql", "postgresql", "unknown"} {
		t.Run(driver, func(t *testing.T) {
			scope, capabilityErr := nosql.DriverScope(driver)
			if err := ValidateMTCDatabaseType(strings.ToUpper(driver)); (err == nil) != (capabilityErr == nil) {
				t.Fatal("MTC configuration accepted an unavailable driver or rejected a compiled driver")
			}
			cfg := &Config{
				AuthorityConfig: &AuthConfig{EnableAdmin: true, ExclusiveSQLAdmin: true},
				DB:              &db.Config{Type: strings.ToUpper(driver), MaxOpenConns: 2},
			}
			wantShared := capabilityErr == nil && scope == database.SharedTransactions
			if err := cfg.ValidateExclusiveSQLAdmin(); (err == nil) != wantShared {
				t.Fatal("exclusive administration did not enforce the shared-store capability")
			}
			for _, limit := range []int{-1, 1} {
				cfg.DB.MaxOpenConns = limit
				if err := cfg.ValidateExclusiveSQLAdmin(); err == nil {
					t.Fatal("exclusive administration accepted insufficient pool capacity")
				}
			}
			cfg.DB.MaxOpenConns = 2
			cfg.AuthorityConfig.EnableAdmin = false
			if err := cfg.ValidateExclusiveSQLAdmin(); err == nil {
				t.Fatal("exclusive administration accepted disabled administration")
			}
		})
	}
	if err := (&Config{AuthorityConfig: &AuthConfig{EnableAdmin: true, ExclusiveSQLAdmin: true}}).ValidateExclusiveSQLAdmin(); err == nil {
		t.Fatal("exclusive administration accepted a missing store")
	}
}
