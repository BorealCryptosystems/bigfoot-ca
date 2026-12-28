// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// Exercise the actual conversion layout, including the sealed ACME and
// replay namespace. A historical CRL remains evidence after expiry.
func TestRestoreConvertedAuthority(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			m := migrationInput(t, engine)
			dir := filepath.Join(m.src.WorkDir, "converted")
			archive := filepath.Join(m.src.WorkDir, "frozen")
			isolated := filepath.Join(m.src.WorkDir, "isolated")
			report, err := Convert(t.Context(), m.src, dir, m.plan, m.prove)
			sourceMust(t, err)
			l := registry.RecoveryLimits{MaxFiles: 64, MaxRows: 2048, MaxScopes: 10, MaxOpen: 32, MaxBytes: 64 << 20}
			f, err := registry.FreezeBackup(t.Context(), dir, archive, report.Config, l)
			sourceMust(t, err)
			if f.Ancillary == (registry.Digest{}) || f.Blocks != 1 || len(f.Scopes) != 1 ||
				f.Scopes[0].Reserved != "5" || f.Scopes[0].Sequence != 1 {
				t.Fatal("incomplete backup")
			}
			next, err := registry.RestoreBackup(t.Context(), archive, isolated, f, f.Digest(), l)
			sourceMust(t, err)
			_, err = OpenLegacyOrders(t.Context(), isolated, engine, report.ACME, m.src.Limits)
			sourceMust(t, err)
			store, err := registry.Open(isolated, next)
			sourceMust(t, err)
			defer func() { sourceMust(t, store.Close()) }()
			der, err := store.ImportedList(f.Scopes[0].Scope)
			sourceMust(t, err)
			if !bytes.Equal(der, m.crl) {
				t.Fatal("imported proof changed")
			}
			if _, err = store.PublishedCRL(f.Scopes[0].Scope, m.plan.Issuers[0].At.Add(4*time.Hour)); err == nil {
				t.Fatal("served expired archive")
			}
		})
	}
}
