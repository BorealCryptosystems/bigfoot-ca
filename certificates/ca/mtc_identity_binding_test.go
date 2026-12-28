// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// Reproduce the two metadata formats predating UUID binding. The source role
// fields and encoding are those of the version-3 MTC schema; all other records
// come from real services and are retained byte for byte.
func legacyMTCIdentityFixture(t *testing.T, cfg *config.Config) []byte {
	t.Helper()
	store, err := openRoleStore(cfg.DB, false)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Shutdown()) }()
	raw, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	require.NoError(t, err)
	var role authorityRoleRecord
	require.NoError(t, json.Unmarshal(raw, &role))
	require.Equal(t, 3, role.Version)
	role.AuthorityID = ""
	legacy, err := json.Marshal(role)
	require.NoError(t, err)
	tx := new(database.Tx)
	tx.Cmp(authorityRoleTable, authorityRoleKey, raw)
	tx.Set(authorityRoleTable, authorityRoleKey, legacy)
	tx.Del(ledger.NoSQLJournalTable(), []byte("journal-domain-v1"))
	require.NoError(t, store.UpdateContext(t.Context(), tx))
	return legacy
}

func checkUnboundMTCRole(t *testing.T, cfg *config.Config, expected []byte) {
	t.Helper()
	store, err := openRoleStore(cfg.DB, false)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Shutdown()) }()
	raw, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	require.NoError(t, err)
	require.Equal(t, expected, raw)
	_, err = store.Get(ledger.NoSQLJournalTable(), []byte("journal-domain-v1"))
	require.True(t, database.IsErrNotFound(err))
}

func TestMTCIdentityBindingLocalStores(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			withRealMTCParticipantDriver(t, driver, func(t *testing.T, ca *CA, _ registry.MTCParticipant, identity registry.MTCIdentity) {
				cfg := ca.config
				require.NoError(t, ca.Stop())
				previous := legacyMTCIdentityFixture(t, cfg)
				for _, name := range []string{"cancelled", "foreign UUID", "foreign role"} {
					t.Run(name, func(t *testing.T) {
						ctx := t.Context()
						request := *cfg
						mtc := *cfg.MTC
						request.MTC = &mtc
						expected := identity.Authority
						switch name {
						case "cancelled":
							var cancel context.CancelFunc
							ctx, cancel = context.WithCancel(ctx)
							cancel()
						case "foreign UUID":
							expected = uuid.New()
						case "foreign role":
							mtc.CAID = []byte{9, 7, 3}
						}
						_, err := BindLegacyMTCIdentity(ctx, &request, expected)
						require.Error(t, err)
						checkUnboundMTCRole(t, cfg, previous)
					})
				}
				result, err := BindLegacyMTCIdentity(t.Context(), cfg, identity.Authority)
				require.NoError(t, err)
				require.Equal(t, identity.Authority, result.Authority)
				require.Equal(t, identity.Origin, result.Journal.Origin)
				require.NotEqual(t, uuid.Nil, result.Journal.Domain)
				_, err = BindLegacyMTCIdentity(t.Context(), cfg, identity.Authority)
				require.Error(t, err, "a second attribution must not replace the identities")
				store, err := db.OpenForRole(cfg.DB)
				require.NoError(t, err)
				defer func() { require.NoError(t, store.Shutdown()) }()
				require.NoError(t, ensureAuthorityRole(store, cfg, &options{}))
				journal, err := ledger.OpenLocalNoSQLJournal(store, identity.Origin, cfg.MTC.MaxEntries, 65535, 65535)
				require.NoError(t, err)
				actual, err := journal.Identity()
				require.NoError(t, err)
				require.Equal(t, result.Journal, actual)
			})
		})
	}
}

func TestMTCIdentityBindingCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CA_BIN")
	if binary == "" {
		t.Skip("BIGFOOT_CA_BIN is required for the server CLI integration test")
	}
	withRealMTCParticipant(t, func(t *testing.T, ca *CA, _ registry.MTCParticipant, identity registry.MTCIdentity) {
		cfg := ca.config
		require.NoError(t, ca.Stop())
		previous := legacyMTCIdentityFixture(t, cfg)
		path := filepath.Join(ratest.Directory(t), "ca.json")
		require.NoError(t, cfg.Save(path))
		bad := exec.CommandContext(t.Context(), binary, "mtc", "bind-identity", path, uuid.NewString())
		output, err := bad.CombinedOutput()
		require.Error(t, err)
		require.Contains(t, string(output), "exact configured authority UUID")
		checkUnboundMTCRole(t, cfg, previous)
		cmd := exec.CommandContext(t.Context(), binary, "mtc", "bind-identity", path, identity.Authority.String())
		output, err = cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		var result MTCIdentityBinding
		require.NoError(t, json.Unmarshal(output, &result))
		require.Equal(t, identity.Authority, result.Authority)
		require.Equal(t, identity.Origin, result.Journal.Origin)
		require.NotEqual(t, uuid.Nil, result.Journal.Domain)
	})
}
