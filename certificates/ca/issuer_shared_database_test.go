// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"testing"

	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

// Prepare actual authority/order tables through NoSQL in an explicitly
// supplied test database. Existing application tables cause refusal. This
// fixture does not qualify operator DDL permissions or the offline installer;
// running services still open the normal schema-validation-only NoSQL path.
func prepareSharedAuthorityFixture(t *testing.T, cfg *config.Config, target testutil.SQLBackend) {
	t.Helper()
	cfg.DB = &db.Config{Type: target.Name, DataSource: target.DSN, MaxOpenConns: 8, SQLOperationTimeout: "15s"}
	role, err := configuredAuthorityRole(cfg, &options{})
	require.NoError(t, err)
	role.Version = 3
	raw, err := json.Marshal(role)
	require.NoError(t, err)
	opened, err := nosql.New(target.Name, target.DSN, nosql.WithMaxOpenConns(2))
	if err != nil {
		t.Fatal("NoSQL fixture connection unavailable")
	}
	var created [][]byte
	t.Cleanup(func() {
		for _, table := range created {
			require.NoError(t, opened.DeleteTable(table))
		}
		require.NoError(t, opened.Close())
	})
	tables := append(emptySQLAuthorityTables(role), emptySQLInitTable)
	inspector, ok := opened.(interface{ TableExists([]byte) (bool, error) })
	require.True(t, ok)
	for _, table := range tables {
		exists, err := inspector.TableExists(table)
		require.NoError(t, err)
		require.False(t, exists, "authority fixture requires absent application tables")
	}
	for _, table := range tables {
		require.NoError(t, opened.CreateTable(table))
		created = append(created, table)
	}
	capacity, ok := opened.(database.ValueCapacity)
	require.True(t, ok)
	for _, r := range emptySQLValueRequirements(role) {
		require.NoError(t, capacity.EnsureValueCapacity(r.Table, r.RequiredBytes, true))
	}
	limits, err := configuredOrderV3Limits(cfg.ACMEOrderLimits)
	require.NoError(t, err)
	tx, _, err := acmedb.BuildEmptyOrdersV3Tx(limits, authorityRoleTable, authorityRoleKey, raw)
	require.NoError(t, err)
	tx.Cmp(authorityRoleTable, authorityEABIndexKey, nil)
	tx.Set(authorityRoleTable, authorityEABIndexKey, authorityEABIndexComplete)
	require.NoError(t, appendSharedSignatureProfiles(tx, cfg))
	require.NoError(t, acmedb.AppendInitialClassicSQLBarrier(tx))
	require.NoError(t, opened.Update(tx))
}
