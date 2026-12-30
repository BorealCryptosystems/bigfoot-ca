// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestMTCFamilyConfiguration(t *testing.T) {
	base := validMTCConfig(t)
	base.LastLogNumber = 3
	base.MaxActiveLandmarks = 8
	store := &db.Config{Type: "bbolt", DataSource: "authority.db"}
	if err := base.ValidateForDatabase("127.0.0.1:9000", store); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var decoded MTCConfig
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.LastLogNumber != 3 || decoded.MaxActiveLandmarks != 8 {
		t.Fatal("family bounds lost during configuration round trip")
	}
	for _, tc := range []struct {
		name        string
		first, last uint16
		budget      int
		want        error
	}{
		{"later genesis", 2, 3, 8, ErrMTCLogRange},
		{"empty range", 1, 1, 8, ErrMTCLogRange},
		{"no budget", 1, 3, 0, ErrMTCFamilyBudget},
		{"negative budget", 1, 3, -1, ErrMTCFamilyBudget},
		{"budget without family", 1, 0, 8, ErrMTCFamilyBudget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := *base
			candidate.LogNumber, candidate.LastLogNumber = tc.first, tc.last
			candidate.MaxActiveLandmarks = tc.budget
			if err := candidate.ValidateForDatabase("127.0.0.1:9000", store); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
		})
	}
	for _, driver := range []string{"mysql", "postgresql"} {
		t.Run(driver, func(t *testing.T) {
			candidate := *base
			candidate.ViewStore = &db.Config{Type: driver, DataSource: "view", Database: "view"}
			authority := &db.Config{Type: driver, DataSource: "authority", Database: "authority"}
			if err := candidate.ValidateForDatabase("127.0.0.1:9000", authority); err != nil {
				t.Fatalf("supported nosql family configuration refused: %v", err)
			}
		})
	}
}

func TestMTCFamilyDriverCapabilities(t *testing.T) {
	cfg := &MTCConfig{LogNumber: 1, LastLogNumber: 3, MaxActiveLandmarks: 8}
	for _, driver := range []string{"bbolt", "badger", "badgerv2", "mysql", "postgresql"} {
		t.Run(driver, func(t *testing.T) {
			if err := cfg.ValidateLogFamily(&db.Config{Type: driver}); err != nil {
				t.Fatalf("declared transaction capability refused: %v", err)
			}
		})
	}
	for _, store := range []*db.Config{nil, {Type: "unsupported-driver"}} {
		if err := cfg.ValidateLogFamily(store); !errors.Is(err, ErrMTCSharedFamily) {
			t.Fatalf("missing transaction capability: got %v", err)
		}
	}
}

func TestMTCFamilyLDPSelection(t *testing.T) {
	cfg := validMTCConfig(t)
	cfg.LastLogNumber = 3
	cfg.MaxActiveLandmarks = 8
	cfg.LDP = &MTCLDPConfig{}
	cfg.Public = &MTCPublicDistributionConfig{PrefixURL: "https://ca.example.test/mtc"}
	for number, want := range map[uint16]string{
		1: "https://ca.example.test/mtc/1/ldp",
		3: "https://ca.example.test/mtc/3/ldp",
	} {
		if got, err := cfg.LDPBaseURIForLog(number); err != nil || got != want {
			t.Fatalf("log %d: %q, %v", number, got, err)
		}
	}
	for _, number := range []uint16{0, 4} {
		if _, err := cfg.LDPBaseURIForLog(number); err == nil {
			t.Fatal("out-of-range LDP accepted")
		}
	}
	cfg.LastLogNumber, cfg.MaxActiveLandmarks = 0, 0
	if _, err := cfg.LDPBaseURIForLog(2); err == nil {
		t.Fatal("single-log configuration selected another log")
	}
	if got, err := cfg.LDPBaseURIForLog(1); err != nil || got != cfg.LDPBaseURI() {
		t.Fatal("single-log endpoint changed")
	}
	cfg.LDP = nil
	if got, err := cfg.LDPBaseURIForLog(1); err != nil || got != "" {
		t.Fatal("disabled LDP produced an endpoint")
	}
}
