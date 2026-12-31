// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/google/uuid"
	"github.com/smallstep/linkedca"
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

func checkPublishedProfiles(t *testing.T, store *db.DB, database *db.Config, exclusive bool) {
	t.Helper()
	profiles, err := adminNoSQL.New(store, admin.DefaultAuthorityID)
	require.NoError(t, err)
	require.Equal(t, exclusive, profiles.SupportsScopedPolicies())
	require.Equal(t, !exclusive, profiles.ReadsSharedProfiles())
	actors, err := profiles.GetAdmins(t.Context())
	require.NoError(t, err)
	require.Len(t, actors, 1)
	ctx := linkedca.NewContextWithAdmin(t.Context(), actors[0])
	cfg := &config.Config{DB: database, SkipValidation: true, AuthorityConfig: &config.AuthConfig{EnableAdmin: true, ExclusiveSQLAdmin: exclusive}}
	cfg.Init()
	a, err := authority.New(cfg, authority.WithSkipInit(), authority.WithDatabase(store), authority.WithAdminDB(profiles))
	require.NoError(t, err)
	require.NoError(t, a.ReloadAdminResources(ctx))
	rows, err := profiles.GetProvisioners(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	for _, p := range rows {
		revision := admin.ProfileRevision(p)
		require.NotEmpty(t, revision)
		require.Equal(t, []string{"ECDSA", "ML-DSA-65"}, admin.SignaturePolicy(p).GetAllowedProfiles())
		if p.Name == "witness" {
			require.Equal(t, actors[0].ProvisionerId, p.Id)
			continue
		}
		require.Equal(t, "disposable", p.Name)
		match := admin.WithProfileDeleteMatch(ctx, strconv.Quote(revision))
		require.ErrorContains(t, a.RemoveProvisioner(ctx, p.Id), "current provisioner revision required")
		err = a.RemoveProvisioner(match, p.Id)
		if exclusive {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, "cannot remove a shared provisioner profile")
			require.ErrorContains(t, profiles.DeleteProvisioner(match, p.Id), "cannot delete unversioned profile controls")
		}
	}
	rows, err = profiles.GetProvisioners(ctx)
	require.NoError(t, err)
	if exclusive {
		require.Len(t, rows, 1)
		require.Equal(t, "witness", rows[0].Name)
	} else {
		require.Len(t, rows, 2)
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
	checkPublishedProfiles(t, active, cfg.DB, true)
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
