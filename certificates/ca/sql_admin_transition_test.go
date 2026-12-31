// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func prepareMigratedAdminStore(t *testing.T, cfg *config.Config, backend string) {
	t.Helper()
	cfg.AuthorityConfig.ExclusiveSQLAdmin = false
	transitionSigner(t, cfg)
	login := cfg.AuthorityConfig.Provisioners[0].(*provisioner.JWK)
	login.ID = ""
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.ACME{Type: "ACME", Name: "disposable", SignaturePolicy: login.SignaturePolicy})
	prepareRAStore(t, cfg, backend)
	shared, err := db.OpenForRole(cfg.DB)
	require.NoError(t, err)
	require.NoError(t, ensureAuthorityRole(shared, cfg, &options{}))
	require.NoError(t, shared.PrepareAuthorityTables())
	checkPublishedProfiles(t, shared, cfg.DB, false)
	require.NoError(t, shared.Shutdown())
	cfg.AuthorityConfig.ExclusiveSQLAdmin = true

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	var dsn, initName, serviceName string
	password := func(name string) string {
		t.Helper()
		data, err := os.ReadFile("/run/ra/" + name + "-root-pass")
		require.NoError(t, err)
		value := strings.TrimSpace(string(data))
		if _, err := hex.DecodeString(value); err != nil || len(value) != 48 {
			t.Fatal("invalid ephemeral password")
		}
		return value
	}
	switch backend {
	case "mysql":
		initName, serviceName = "root@%", "ra_service@%"
		dsn = fmt.Sprintf("root:%s@tcp(mysql:3306)/ra_test?tls=true&parseTime=true", password("mysql"))
	case "postgresql":
		initName, serviceName = "postgres", "ra_service"
		dsn = fmt.Sprintf("postgres://postgres:%s@pg:5432/ra_test?sslmode=verify-full&sslrootcert=/run/ra/pg-cert.pem", password("pg"))
	default:
		t.Fatal("unexpected SQL test backend")
	}
	initializer := *cfg.DB
	initializer.DataSource = dsn
	initializer.MaxOpenConns = 1
	target, err := SQLAuthorityTargetDigest(ctx, &initializer)
	require.NoError(t, err)
	upgrade := func() error {
		return EnableExclusiveSQLAdmin(ctx, cfg, &initializer, initName, serviceName, target)
	}
	require.Error(t, upgrade(), "service allowed to log in")
	require.NoError(t, testutil.SetFixtureServiceLogin(ctx, backend, dsn, serviceName, false))
	target[0] ^= 1
	require.Error(t, upgrade(), "wrong inspected database target")
	target[0] ^= 1
	testSQLAdminBarriers(t, ctx, &initializer, upgrade)
	testStaleSQLAdminMigration(t, ctx, cfg, &initializer, initName, serviceName)
	require.NoError(t, upgrade())
	require.Error(t, upgrade(), "second upgrade of the same role was accepted")
	require.NoError(t, testutil.SetFixtureServiceLogin(ctx, backend, dsn, serviceName, true))
}

func testSQLAdminBarriers(t *testing.T, ctx context.Context, initializer *db.Config, upgrade func() error) {
	t.Helper()
	store, err := db.OpenForRole(initializer)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Shutdown()) }()
	barrier := []byte("acme_classic_finalization_barrier")
	state := []byte("state")
	wire, err := store.GetBounded(barrier, state, 512)
	require.NoError(t, err)
	require.NoError(t, store.Del(barrier, state))
	require.Error(t, upgrade(), "absent finalizer barrier")
	active := strings.Replace(string(wire), `"ownerCount":0`, `"ownerCount":1`, 1)
	require.NotEqual(t, string(wire), active)
	require.NoError(t, store.Set(barrier, state, []byte(active)))
	require.Error(t, upgrade(), "active finalizer")
	require.NoError(t, store.Set(barrier, state, wire))
	owners := []byte("acme_classic_finalization_owner")
	key := []byte("inconsistent-owner")
	require.NoError(t, store.Set(owners, key, []byte("unexpected")))
	require.Error(t, upgrade(), "owner row contradicts idle barrier")
	require.NoError(t, store.Del(owners, key))
	require.NoError(t, ctx.Err())
}

// Change the generation from a second physical session after the initializer
// has checked its target. A stale observation must not publish a new role.
func testStaleSQLAdminMigration(t *testing.T, ctx context.Context, cfg *config.Config, initializer *db.Config, initName, serviceName string) {
	t.Helper()
	pinned, err := db.OpenForRole(initializer)
	require.NoError(t, err)
	defer func() { require.NoError(t, pinned.Shutdown()) }()
	other, err := db.OpenForRole(initializer)
	require.NoError(t, err)
	defer func() { require.NoError(t, other.Shutdown()) }()
	session, err := pinned.OpenEmptyAuthorityInit(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, session.Close()) }()
	require.NoError(t, session.VerifyRuntimeExclusion(ctx, initName, serviceName))
	before, err := session.GetBounded(ctx, authorityRoleTable, authorityRoleKey, 4096)
	require.NoError(t, err)
	role, err := configuredAuthorityRole(cfg, &options{})
	require.NoError(t, err)
	role.Version = 3
	after, err := json.Marshal(role)
	require.NoError(t, err)
	barrier := []byte("acme_classic_finalization_barrier")
	state := []byte("state")
	wire, err := session.GetBounded(ctx, barrier, state, 512)
	require.NoError(t, err)
	changed := strings.Replace(string(wire), `"generation":1`, `"generation":2`, 1)
	require.NotEqual(t, string(wire), changed)
	require.NoError(t, other.Set(barrier, state, []byte(changed)))
	transition := database.SQLAdminTransition{
		CurrentRole: before,
		NextRole:    after,
		Barrier:     wire,
	}
	owner, ok := session.(interface {
		EnableExclusiveSQLAdmin(context.Context, database.SQLAdminTransition) error
	})
	require.True(t, ok)
	require.ErrorIs(t, owner.EnableExclusiveSQLAdmin(ctx, transition), database.ErrCompareFailed)
	still, err := other.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	require.NoError(t, err)
	require.Equal(t, before, still)
}
