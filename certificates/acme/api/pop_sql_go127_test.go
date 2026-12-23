// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// These service credentials must reference fresh, isolated schemas created
// by bigfoot-sql-init with a four-order PoP quota and no runtime DDL rights.
func TestSQLPoPHTTPSLifecycle(t *testing.T) {
	if os.Getenv("BIGFOOT_TEST_ACME_POP_DISPOSABLE") != "1" {
		t.Skip("requires isolated, initialized PostgreSQL and MySQL PoP stores")
	}
	profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, profile := range compositekem.Profiles() {
		if profile.Available() {
			profiles = append(profiles, mlkem.Profile(profile))
		}
	}
	for _, driver := range []string{"postgresql", "mysql"} {
		for _, profile := range profiles {
			t.Run(driver+"/"+string(profile), func(t *testing.T) {
				testPoPRealACMEIssuanceWithHook(t, driver, profile, false, false, false, false, false, true, nil, sharedAuthorityFixtureStore)
			})
		}
	}
}

func sqlPoPTestConfig(t *testing.T, driver string, cfg *config.Config) *db.Config {
	t.Helper()
	var input struct {
		DB        db.Config `json:"db"`
		Authority struct {
			AuthorityID string `json:"authorityId"`
		} `json:"authority"`
		PoP config.ACMEPoPConfig `json:"acmePoP"`
	}
	path := os.Getenv("BIGFOOT_TEST_ACME_POP_" + strings.ToUpper(driver) + "_CONFIG")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot open disposable PoP service configuration")
	}
	defer clear(raw)
	if json.Unmarshal(raw, &input) != nil || input.DB.Type != driver || input.DB.DataSource == "" ||
		input.DB.Database == "" || input.Authority.AuthorityID == "" || input.PoP.Validate() != nil ||
		input.PoP.MaxActiveOrders != 4 || input.PoP.MaxActivePerAccount != 4 || input.PoP.MaxStoredOrderBytes != 32<<10 ||
		input.PoP.SQLConflictRetries <= 0 {
		t.Fatal("invalid disposable PoP service configuration")
	}
	cfg.AuthorityConfig.AuthorityID = input.Authority.AuthorityID
	cfg.ACMEPoP = &input.PoP
	cfg.DB = &input.DB
	return cfg.DB
}
