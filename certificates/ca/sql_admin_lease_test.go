// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestExclusiveSQLAdminRole(t *testing.T) {
	cfg := &config.Config{
		DB: &db.Config{Type: "mysql", MaxOpenConns: 2},
		AuthorityConfig: &config.AuthConfig{
			AuthorityID: uuid.NewString(),
			EnableAdmin: true,
		},
	}
	shared, err := configuredAuthorityRole(cfg, &options{})
	require.NoError(t, err)
	plain, err := json.Marshal(shared)
	require.NoError(t, err)
	require.NotContains(t, string(plain), "exclusiveSQLAdmin")

	a := cfg.AuthorityConfig
	a.ExclusiveSQLAdmin = true
	exclusive, err := configuredAuthorityRole(cfg, &options{})
	require.NoError(t, err)
	require.True(t, exclusive.ExclusiveSQLAdmin)
	wire, err := json.Marshal(exclusive)
	require.NoError(t, err)
	require.NotEqual(t, plain, wire)
	_, err = configuredAuthorityRole(cfg, &options{linkedCAToken: "synthetic"})
	require.Error(t, err)
	a.DeploymentType = "linked"
	require.Error(t, cfg.ValidateExclusiveSQLAdmin())
	a.DeploymentType = "standalone"
	a.EnableAdmin = false
	require.Error(t, cfg.ValidateExclusiveSQLAdmin())
	a.EnableAdmin = true
	cfg.DB.Type = "bbolt"
	require.Error(t, cfg.ValidateExclusiveSQLAdmin())
	cfg.DB.Type = "postgresql"
	cfg.DB.MaxOpenConns = 1
	require.Error(t, cfg.ValidateExclusiveSQLAdmin())
	cfg.DB.MaxOpenConns = 0
	require.NoError(t, cfg.ValidateExclusiveSQLAdmin())
	cfg.RAOperations = &config.RAOperationsConfig{}
	require.Error(t, cfg.ValidateExclusiveSQLAdmin())

	rec := httptest.NewRecorder()
	requireSQLAdminLease(nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached a handler without an owner")
	})).ServeHTTP(rec, httptest.NewRequest("GET", "/health", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestExclusiveSQLAdminStore requires fresh PostgreSQL and MySQL fixtures.
// Each has a separate initializer and a data-only service account.
func TestExclusiveSQLAdminStore(t *testing.T) {
	if os.Getenv("BIGFOOT_ADMIN_TEST_DISPOSABLE_SQL") != "1" {
		t.Skip("disposable SQL administration fixtures are not configured")
	}
	for _, backend := range []string{"postgresql", "mysql"} {
		t.Run(backend, func(t *testing.T) {
			cfg := &config.Config{
				AuthorityConfig: &config.AuthConfig{
					AuthorityID:       uuid.NewString(),
					EnableAdmin:       true,
					ExclusiveSQLAdmin: true,
				},
			}
			prepareMigratedAdminStore(t, cfg, backend)
			checkSQLAdminStore(t, cfg)
		})
	}
}

func checkSQLAdminStore(t *testing.T, cfg *config.Config) {
	t.Helper()
	cfg.DB.MaxOpenConns = 2
	open := func() *db.DB {
		store, err := db.OpenForRole(cfg.DB)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Shutdown()) })
		return store
	}
	active, other := open(), open()
	opts := &options{}
	require.NoError(t, ensureAuthorityRole(active, cfg, opts))
	cfg.AuthorityConfig.ExclusiveSQLAdmin = false
	require.Error(t, ensureAuthorityRole(other, cfg, opts))
	cfg.AuthorityConfig.ExclusiveSQLAdmin = true
	require.NoError(t, acquireSQLAdminLease(active, cfg, opts))
	require.NoError(t, active.SQLAdminLeaseHealth())
	require.Error(t, active.AuthorityFenceHealth())
	require.False(t, active.ACMEMTCLifecycleSupported())
	require.Error(t, acquireSQLAdminLease(other, cfg, opts))
	require.NoError(t, active.PrepareAuthorityTables())
	serial := "314159"
	require.NoError(t, active.Revoke(&db.RevokedCertificateInfo{Serial: serial}))
	revoked, err := other.IsRevoked(serial)
	require.NoError(t, err)
	require.True(t, revoked)
	require.NoError(t, active.ReleaseSQLAuthorityFence())
	require.Error(t, active.SQLAdminLeaseHealth())
	require.NoError(t, acquireSQLAdminLease(other, cfg, opts))
	require.Error(t, active.Revoke(&db.RevokedCertificateInfo{Serial: "314160"}))
	revoked, err = other.IsRevoked("314160")
	require.NoError(t, err)
	require.False(t, revoked)
	require.NoError(t, other.SQLAdminLeaseHealth())
}
