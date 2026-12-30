// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestCheckConfigMTCAuthorityIdentity(t *testing.T) {
	const marker = "untrusted-identity-marker"
	for _, id := range []string{"", "00000000-0000-0000-0000-000000000000", marker} {
		t.Run("reject-"+id, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "ca.json")
			data, err := json.Marshal(map[string]any{
				"password":  marker,
				"authority": map[string]any{"authorityId": id},
				"mtc":       map[string]any{},
				"db":        map[string]any{"type": "bbolt", "dataSource": filepath.Join(dir, "untouched.db")},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			var report, text bytes.Buffer
			jsonErr := checkConfiguration([]string{"--json", path}, &report)
			textErr := checkConfiguration([]string{path}, &text)
			var result checkResult
			if err := json.Unmarshal(report.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if jsonErr == nil || textErr == nil || result.Valid || len(result.Incompatibilities) != 1 {
				t.Fatal("invalid MTC identity did not produce a single refusal")
			}
			if result.Incompatibilities[0] != config.ErrMTCAuthorityID.Error() || !strings.Contains(text.String(), config.ErrMTCAuthorityID.Error()) {
				t.Fatal("missing actionable MTC identity diagnostic")
			}
			if strings.Contains(report.String(), marker) || strings.Contains(text.String(), marker) {
				t.Fatal("untrusted identity or password disclosed")
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatal("configuration check opened or modified the store")
			}
		})
	}
}

func TestCheckConfigMTCFamilyDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name                string
		first, last, budget int
		driver              string
		want                error
	}{
		{"range", 2, 3, 8, "bbolt", config.ErrMTCLogRange},
		{"budget", 1, 3, 0, "bbolt", config.ErrMTCFamilyBudget},
		// Both drivers support family transactions. The incomplete CLI fixture
		// must reach field validation rather than claim a missing capability.
		{"mysql", 1, 3, 8, "mysql", errors.New("cannot load configuration or incompatible issuer, listener, challenge or provisioner policy")},
		{"postgresql", 1, 3, 8, "postgresql", errors.New("cannot load configuration or incompatible issuer, listener, challenge or provisioner policy")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const marker = "untrusted-family-input"
			dir := t.TempDir()
			path := filepath.Join(dir, "ca.json")
			data, err := json.Marshal(map[string]any{
				"password":  marker,
				"address":   "127.0.0.1:9000",
				"authority": map[string]any{"authorityId": uuid.NewString()},
				"db": map[string]any{
					"type": tc.driver, "dataSource": filepath.Join(dir, marker+"-authority"), "database": "authority",
				},
				"mtc": map[string]any{
					"logNumber": tc.first, "lastLogNumber": tc.last, "maxActiveLandmarks": tc.budget,
					"viewStore": map[string]any{
						"type": tc.driver, "dataSource": filepath.Join(dir, marker+"-view"), "database": "view",
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			var report, text bytes.Buffer
			jsonErr := checkConfiguration([]string{"--json", path}, &report)
			textErr := checkConfiguration([]string{path}, &text)
			var result checkResult
			if err := json.Unmarshal(report.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if jsonErr == nil || textErr == nil || result.Valid || len(result.Incompatibilities) != 1 ||
				result.Incompatibilities[0] != tc.want.Error() || !strings.Contains(text.String(), tc.want.Error()) {
				t.Fatalf("missing family diagnostic: %s", report.String())
			}
			if strings.Contains(report.String(), marker) || strings.Contains(text.String(), marker) {
				t.Fatal("untrusted configuration input disclosed")
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatal("configuration check opened a store")
			}
		})
	}
}
