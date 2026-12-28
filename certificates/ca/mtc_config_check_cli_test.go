// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func TestMTCConfigCheckUUIDCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CA_BIN")
	if binary == "" {
		t.Skip("BIGFOOT_CA_BIN is required for the server CLI integration test")
	}
	runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
		cfg.CRL = &config.CRLConfig{
			Enabled:       true,
			CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
		}
	}, func(t *testing.T, _ *CA, startErr error, cfg *config.Config, _ mtcOptions, _ []net.Listener) {
		if startErr != nil {
			t.Fatal(startErr)
		}
		const marker = "untrusted-logical-identity"
		for _, id := range []string{cfg.AuthorityConfig.AuthorityID, "", marker} {
			t.Run("identity-"+id, func(t *testing.T) {
				changed := *cfg
				auth := *cfg.AuthorityConfig
				auth.AuthorityID = id
				changed.AuthorityConfig = &auth
				path := filepath.Join(t.TempDir(), "ca.json")
				if err := changed.Save(path); err != nil {
					t.Fatal(err)
				}
				valid := id == cfg.AuthorityConfig.AuthorityID
				for _, jsonOutput := range []bool{false, true} {
					args := []string{"config", "check", path}
					if jsonOutput {
						args = append(args, "--json")
					}
					cmd := exec.CommandContext(t.Context(), binary, args...)
					out, err := cmd.Output()
					if (err == nil) != valid {
						t.Fatalf("unexpected configuration check status: %v", err)
					}
					if strings.Contains(string(out), marker) {
						t.Fatal("untrusted identity disclosed")
					}
					if jsonOutput {
						var report struct {
							Valid             bool     `json:"valid"`
							Role              string   `json:"role"`
							Incompatibilities []string `json:"incompatibilities"`
						}
						if err := json.Unmarshal(out, &report); err != nil {
							t.Fatal(err)
						}
						if report.Valid != valid || valid && report.Role != "mtc" {
							t.Fatal("incorrect MTC configuration report")
						}
						if !valid && (len(report.Incompatibilities) != 1 || report.Incompatibilities[0] != config.ErrMTCAuthorityID.Error()) {
							t.Fatal("missing identity diagnostic in JSON")
						}
					} else if valid && !strings.Contains(string(out), "Valid: true") || !valid && !strings.Contains(string(out), config.ErrMTCAuthorityID.Error()) {
						t.Fatal("incorrect text configuration report")
					}
				}
			})
		}
	})
}
