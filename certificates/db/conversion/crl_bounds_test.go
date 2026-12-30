// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestConversionCRLBoundPreflight(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			for _, bound := range []string{"", "-1", "01", "+1", "2", strings.Repeat("9", 49)} {
				t.Run("bound="+bound, func(t *testing.T) {
					m := migrationInput(t, engine)
					m.plan.Issuers[0].Bound = bound
					dir := filepath.Join(m.src.WorkDir, "invalid-bound")
					_, err := Convert(t.Context(), m.src, dir, m.plan, m.prove)
					if !errors.Is(err, ErrUnresolved) || !strings.Contains(err.Error(), ".Bound") ||
						!strings.Contains(err.Error(), m.plan.Issuers[0].Generation.String()) {
						t.Fatalf("missing field/issuer diagnostic: %v", err)
					}
					if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) || !m.src.unchanged() {
						t.Fatalf("invalid bound changed source or created target: %v", err)
					}
				})
			}
			for _, bound := range []string{"0", "5"} {
				t.Run("unpublished="+bound, func(t *testing.T) {
					m := migrationNumber(t, engine, -1)
					m.plan.Issuers[0].Bound = bound
					dir := filepath.Join(m.src.WorkDir, "explicit-bound")
					report, err := Convert(t.Context(), m.src, dir, m.plan, m.prove)
					sourceMust(t, err)
					live, err := registry.Open(dir, report.Config)
					sourceMust(t, err)
					defer func() { sourceMust(t, live.Close()) }()
					leaf, err := live.Resolve("25", m.plan.Issuers[0].Generation)
					sourceMust(t, err)
					head, err := live.CRLStatus(leaf.Request.Publication)
					sourceMust(t, err)
					next, err := head.NextNumber()
					sourceMust(t, err)
					want := "1"
					if bound == "5" {
						want = "6"
					}
					if report.After.HasList || head.Published.Number != "" || next != want {
						t.Fatalf("reservation confused with publication: %+v, next=%s", head, next)
					}
				})
			}
		})
	}
}
