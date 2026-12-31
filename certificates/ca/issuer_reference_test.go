// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func retainReference(t *testing.T, file string) string {
	t.Helper()
	raw, err := os.ReadFile(file + ".revision")
	require.NoError(t, err)
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	path := filepath.Join(dir, "retained.revision")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	return path
}

func checkRestoreRefusals(t *testing.T, f issuerFileFixture) string {
	t.Helper()
	path := retainReference(t, f.filename)
	correct, err := readIssuerReference(path)
	require.NoError(t, err)
	doc := readGuidedCheckpoint(t, f.filename)
	require.Equal(t, confirmedIssuerReference(doc, doc.Revision), correct)
	refuse := func(path string) {
		bad, e := LoadIssuerServiceForRestore(t.Context(), f.cfg, f.filename, path)
		require.ErrorIs(t, e, errIssuerFreshness)
		require.Nil(t, bad)
	}
	refuse("")
	refuse(path + ".missing")
	refuse(f.filename + ".revision")
	for _, field := range []string{"authority", "epoch", "revision", "candidate"} {
		invalid := correct
		switch field {
		case "authority":
			invalid.Authority[0] ^= 1
		case "epoch":
			invalid.Epoch++
		case "revision":
			invalid.Revision--
		case "candidate":
			invalid.Candidate = strings.Repeat("f", 64)
		}
		data, e := json.Marshal(invalid)
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(path, data, 0600))
		refuse(path)
	}
	ref, err := readIssuerReference(f.filename + ".revision")
	require.NoError(t, err)
	require.Equal(t, correct, ref)
	return retainReference(t, f.filename)
}

// Capture the isolated test registry before either process changes it.
// Restore only after both have closed. No authority or driver handle is used.
func captureGuidedRegistry(t *testing.T, doc IssuerServiceFile) func(*testing.T) {
	t.Helper()
	site := doc.RegistryConfiguration.Site
	table := []byte("bigfoot_registry_" + strings.ReplaceAll(site.Domain.String(), "-", ""))
	db, err := openIssuerDatabase(site.Engine, doc.RegistryDatabase, false)
	require.NoError(t, err)
	rows, err := db.List(table)
	require.NoError(t, db.Close())
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	return func(t *testing.T) {
		t.Helper()
		db, err := openIssuerDatabase(site.Engine, doc.RegistryDatabase, false)
		require.NoError(t, err)
		defer func() { require.NoError(t, db.Close()) }()
		current, err := db.List(table)
		require.NoError(t, err)
		require.Greater(t, len(current), len(rows))
		require.NoError(t, db.Modify(t.Context(), database.TransactionLimits{MaxKeyBytes: 1024, MaxValueBytes: 2 << 20}, func(tx database.WriteTransaction) error {
			for _, r := range current {
				if e := tx.Del(table, r.Key); e != nil {
					return e
				}
			}
			for _, r := range rows {
				if e := tx.Set(table, r.Key, r.Value); e != nil {
					return e
				}
			}
			return nil
		}))
	}
}

func verifyGuidedRollback(t *testing.T, restore func(*testing.T), cfg config.Config, peer issuerProcessInput, older []byte, latest string) {
	t.Helper()
	restore(t)
	doc := peer.Service
	writeIssuerDocument(t, peer.RuntimeFile, doc)
	require.NoError(t, os.WriteFile(peer.RuntimeFile+".revision", older, 0600))
	old, err := readIssuerReference(peer.RuntimeFile + ".revision")
	require.NoError(t, err)
	require.Equal(t, confirmedIssuerReference(doc, doc.Revision), old)
	recent, err := readIssuerReference(latest)
	require.NoError(t, err)
	require.Greater(t, recent.Revision, old.Revision)
	store, err := openIssuerRegistry(doc.RegistryDirectory, doc.RegistryConfiguration, doc.RegistryDatabase)
	require.NoError(t, err)
	restored, err := store.CurrentRevision()
	require.NoError(t, store.Close())
	require.NoError(t, err)
	require.Equal(t, doc.Revision, restored)
	cfg.Restoration = "suspended"
	service, err := LoadIssuerService(t.Context(), &cfg, peer.RuntimeFile)
	require.ErrorIs(t, err, errIssuerFreshness)
	require.Nil(t, service)
	cfg.Restoration = ""
	for _, reference := range []string{latest, latest + ".missing"} {
		service, err = LoadIssuerServiceForRestore(t.Context(), &cfg, peer.RuntimeFile, reference)
		require.ErrorIs(t, err, errIssuerFreshness)
		require.Nil(t, service)
	}
	after, err := os.ReadFile(peer.RuntimeFile + ".revision")
	require.NoError(t, err)
	require.Equal(t, older, after)
}
