// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

func TestIssuerRegistryDatabase(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			doc, manifest, public := issuerInitializationFixture(t, registry.Engine(target.Name), "local")
			secret := filepath.Join(t.TempDir(), "connection")
			require.NoError(t, os.WriteFile(secret, []byte(target.DSN), 0600))
			maintenancetest.PrivateFile(t, secret)
			doc.RegistryDatabase = &IssuerRegistryDatabase{
				Type: target.Name, DataSourceFile: secret, MaxOpenConns: 2, SQLOperationTimeout: "15s",
			}
			writeIssuerInitialization(t, manifest, doc)
			directory := filepath.Join(t.TempDir(), "registry")
			// Cleanup uses only the NoSQL interface and this test's unique namespace.
			t.Cleanup(func() {
				site, err := registry.ReadIntent(directory)
				if err != nil {
					return
				}
				opened, err := openIssuerDatabase(site.Engine, doc.RegistryDatabase, true)
				require.NoError(t, err)
				table := []byte("bigfoot_registry_" + strings.ReplaceAll(site.Domain.String(), "-", ""))
				require.NoError(t, opened.DeleteTable(table))
				require.NoError(t, opened.Close())
			})
			result, err := InitializeIssuerRegistry(t.Context(), directory, manifest)
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(result.CSR)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())
			require.Equal(t, public, csr.RawSubjectPublicKeyInfo)
			_, err = os.Lstat(filepath.Join(directory, "store"))
			require.True(t, os.IsNotExist(err), "SQL initialization created a local store")
			published, err := registry.Published(directory)
			require.NoError(t, err)
			require.Equal(t, result.Configuration, published)
			checkInitialState := func() {
				t.Helper()
				store, err := openIssuerRegistry(directory, published, doc.RegistryDatabase)
				require.NoError(t, err)
				stored, err := store.InitialCSR()
				require.NoError(t, err)
				require.Equal(t, result.CSR, stored)
				head, err := store.CurrentRevision()
				require.NoError(t, err)
				require.Equal(t, registry.Revision{Number: published.Revision}, head)
				require.NoError(t, store.Close())
			}
			checkInitialState()
			_, err = InitializeIssuerRegistry(t.Context(), directory, manifest)
			require.ErrorIs(t, err, registry.ErrConflict)
			// The service loader rejects an active service file bound to a
			// different, unactivated authority before opening any provider.
			service := issuerFileSetup(t, false)
			require.NotEqual(t, published.Site.Authority.String(), service.cfg.AuthorityConfig.AuthorityID)
			require.Greater(t, service.doc.Revision.Number, published.Revision)
			service.doc.RegistryDirectory = directory
			service.doc.RegistryConfiguration = published
			service.doc.RegistryDatabase = doc.RegistryDatabase
			writeIssuerDocument(t, service.filename, service.doc)
			loaded, err := LoadIssuerService(t.Context(), service.cfg, service.filename)
			require.ErrorIs(t, err, ErrIssuerServiceFile)
			require.Nil(t, loaded)
			checkInitialState()
			for _, listener := range service.listeners {
				require.NoError(t, listener.Close())
			}
			changed := published
			changed.PublicKey[0] ^= 1
			_, err = openIssuerRegistry(directory, changed, doc.RegistryDatabase)
			require.Error(t, err)
			_, err = openIssuerRegistry(directory, published, nil)
			require.ErrorIs(t, err, ErrIssuerServiceFile)
		})
	}
}

func TestIssuerRegistryDatabaseRefusals(t *testing.T) {
	file := filepath.Join(t.TempDir(), "connection")
	require.NoError(t, os.WriteFile(file, []byte("invalid\nconnection"), 0600))
	maintenancetest.PrivateFile(t, file)
	cfg := IssuerRegistryDatabase{Type: "postgresql", DataSourceFile: file}
	for _, mutate := range []func(*IssuerRegistryDatabase){
		func(c *IssuerRegistryDatabase) { c.Type = "mysql" },
		func(c *IssuerRegistryDatabase) { c.Type = "" },
		func(c *IssuerRegistryDatabase) { c.MaxOpenConns = -1 },
		func(c *IssuerRegistryDatabase) { c.SQLOperationTimeout = "0s" },
		func(c *IssuerRegistryDatabase) { c.SQLOperationTimeout = "invalid" },
		func(c *IssuerRegistryDatabase) { c.DataSourceFile = "relative" },
	} {
		bad := cfg
		mutate(&bad)
		require.False(t, validIssuerRegistrySelection(registry.PostgreSQL, &bad))
		_, err := openIssuerDatabase(registry.PostgreSQL, &bad, false)
		require.ErrorIs(t, err, ErrIssuerServiceFile)
	}
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2, registry.Memory} {
		require.False(t, validIssuerRegistrySelection(engine, &cfg))
	}
	_, err := openIssuerDatabase(registry.PostgreSQL, &cfg, false)
	require.ErrorIs(t, err, ErrIssuerServiceFile)
	require.NoError(t, os.WriteFile(file, []byte("postgresql://%zz"), 0600))
	_, err = openIssuerDatabase(registry.PostgreSQL, &cfg, false)
	require.ErrorIs(t, err, ErrIssuerServiceFile)
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Chmod(file, 0644))
		_, err := openIssuerDatabase(registry.PostgreSQL, &cfg, false)
		require.ErrorIs(t, err, ErrIssuerServiceFile)
	}
	_, err = openIssuerDatabase(registry.PostgreSQL, nil, false)
	require.ErrorIs(t, err, ErrIssuerServiceFile)
}
