// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

var familyTestTable = []byte("mtc_family_catalog")
var familyTestKey = []byte("catalog")
var familyRoleTable = []byte("test_authority_role")

func familyFixture(t *testing.T, driver string) (*authoritydb.DB, *authoritydb.Config, ledger.NoSQLFamilyConfig) {
	t.Helper()
	ownerConfig := &authoritydb.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "authority")}
	owner, err := authoritydb.OpenForRole(ownerConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Shutdown()) })
	for _, table := range append(ledger.NoSQLFamilyTables(), familyRoleTable) {
		require.NoError(t, owner.CreateTable(table))
	}
	return owner, ownerConfig, ledger.NoSQLFamilyConfig{
		CAID: []byte{1, 2, 3}, CAPublicHash: [32]byte{9}, Last: 3, Capacity: 32,
	}
}

func familyRolePublication() *database.Tx {
	tx := new(database.Tx)
	tx.Cmp(familyRoleTable, []byte("role"), nil)
	tx.Set(familyRoleTable, []byte("role"), []byte("mtc-authority"))
	return tx
}

func initializeFamily(t *testing.T, owner database.DB, config ledger.NoSQLFamilyConfig) *ledger.NoSQLFamily {
	t.Helper()
	family, err := ledger.InitializeLocalNoSQLFamily(context.Background(), owner, config, uuid.New(),
		[][]byte{familyRoleTable}, familyRolePublication())
	require.NoError(t, err)
	return family
}

func TestNoSQLFamilyPublication(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			owner, ownerConfig, config := familyFixture(t, driver)
			ctx := context.Background()
			_, err := ledger.OpenLocalNoSQLFamily(ctx, owner, config)
			require.Error(t, err)
			publication := familyRolePublication()
			publication.Cmp(familyRoleTable, []byte("refuse"), []byte{1})
			publication.Operations[0].Result = []byte("caller-owned")
			_, err = ledger.InitializeLocalNoSQLFamily(ctx, owner, config, uuid.New(), [][]byte{familyRoleTable}, publication)
			require.ErrorIs(t, err, database.ErrCompareFailed)
			require.Equal(t, []byte("caller-owned"), publication.Operations[0].Result)
			for _, table := range append(ledger.NoSQLFamilyTables(), familyRoleTable) {
				occupied, err := owner.HasAny(table)
				require.NoError(t, err)
				require.False(t, occupied)
			}
			family := initializeFamily(t, owner, config)
			identity, current, err := family.Current(ctx)
			require.NoError(t, err)
			require.Equal(t, uint16(1), current)
			journal, err := family.Journal(ctx, current, 65535, 65535)
			require.NoError(t, err)
			journalID, err := journal.Identity()
			require.NoError(t, err)
			require.Equal(t, identity.Domain, journalID.Domain)
			origin, err := certificate.LogOrigin(config.CAID, current)
			require.NoError(t, err)
			require.Equal(t, origin, journalID.Origin)
			for _, number := range []uint16{0, 2, 3, 65535} {
				_, err := family.Journal(ctx, number, 65535, 65535)
				require.Error(t, err)
			}
			_, err = ledger.InitializeLocalNoSQLFamily(ctx, owner, config, uuid.New(), [][]byte{familyRoleTable}, familyRolePublication())
			require.Error(t, err)
			require.NoError(t, owner.Shutdown())
			reopened, err := authoritydb.OpenForRole(ownerConfig)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Shutdown()) }()
			family, err = ledger.OpenLocalNoSQLFamily(ctx, reopened, config)
			require.NoError(t, err)
			again, current, err := family.Current(ctx)
			require.NoError(t, err)
			require.Equal(t, identity, again)
			require.Equal(t, uint16(1), current)
			_, err = family.Journal(ctx, 1, 65535, 65535)
			require.NoError(t, err)
		})
	}
}

func TestNoSQLFamilyRefusals(t *testing.T) {
	owner, _, config := familyFixture(t, "bbolt")
	ctx := context.Background()
	invalid := []ledger.NoSQLFamilyConfig{config, config, config, config, config}
	invalid[0].CAID = []byte{0}
	invalid[1].CAPublicHash = [32]byte{}
	invalid[2].Last = 1
	invalid[3].Capacity = 0
	invalid[4].Capacity = 1 << 48
	for _, cfg := range invalid {
		_, err := ledger.InitializeLocalNoSQLFamily(ctx, owner, cfg, uuid.New(), [][]byte{familyRoleTable}, familyRolePublication())
		require.Error(t, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err := ledger.InitializeLocalNoSQLFamily(canceled, owner, config, uuid.New(), [][]byte{familyRoleTable}, familyRolePublication())
	require.ErrorIs(t, err, context.Canceled)
	_, err = ledger.InitializeLocalNoSQLFamily(ctx, owner, config, uuid.New(), nil, familyRolePublication())
	require.Error(t, err)
	_, err = ledger.InitializeLocalNoSQLFamily(ctx, owner, config, uuid.New(), [][]byte{familyTestTable}, familyRolePublication())
	require.Error(t, err)
	family := initializeFamily(t, owner, config)
	for _, change := range []func(*ledger.NoSQLFamilyConfig){
		func(c *ledger.NoSQLFamilyConfig) { c.CAID = []byte{7} },
		func(c *ledger.NoSQLFamilyConfig) { c.CAPublicHash[0]++ },
		func(c *ledger.NoSQLFamilyConfig) { c.Last++ },
		func(c *ledger.NoSQLFamilyConfig) { c.Capacity++ },
	} {
		cfg := config
		change(&cfg)
		_, err = ledger.OpenLocalNoSQLFamily(ctx, owner, cfg)
		require.Error(t, err)
	}
	_, _, err = family.Current(canceled)
	require.ErrorIs(t, err, context.Canceled)
	_, err = family.Journal(canceled, 1, 65535, 65535)
	require.ErrorIs(t, err, context.Canceled)
	_, err = family.Journal(ctx, 1, 0, 65535)
	require.Error(t, err)
	// Configuration slices are copied; callers cannot silently rename an open family.
	config.CAID[0] = 99
	_, _, err = family.Current(ctx)
	require.NoError(t, err)
}

func TestNoSQLFamilyStoredIdentity(t *testing.T) {
	owner, _, config := familyFixture(t, "bbolt")
	family := initializeFamily(t, owner, config)
	ctx := context.Background()
	original, err := owner.Get(familyTestTable, familyTestKey)
	require.NoError(t, err)
	for _, offset := range []int{0, 1, 17, 49, 51, 53, 61} {
		raw := bytes.Clone(original)
		raw[offset] ^= 255
		require.NoError(t, owner.Set(familyTestTable, familyTestKey, raw))
		_, _, err := family.Current(ctx)
		require.Error(t, err)
	}
	for _, raw := range [][]byte{nil, original[:70], append(bytes.Clone(original), 0)} {
		require.NoError(t, owner.Set(familyTestTable, familyTestKey, raw))
		_, _, err := family.Current(ctx)
		require.Error(t, err)
	}
	// A valid catalog from a different store must not replace the open domain.
	other, _, _ := familyFixture(t, "bbolt")
	initializeFamily(t, other, config)
	foreign, err := other.Get(familyTestTable, familyTestKey)
	require.NoError(t, err)
	require.NoError(t, owner.Set(familyTestTable, familyTestKey, foreign))
	_, _, err = family.Current(ctx)
	require.Error(t, err)
	// Opening that catalog afresh still cannot admit the first store's journal.
	changed, err := ledger.OpenLocalNoSQLFamily(ctx, owner, config)
	require.NoError(t, err)
	_, err = changed.Journal(ctx, 1, 65535, 65535)
	require.Error(t, err)
	require.NoError(t, owner.Set(familyTestTable, familyTestKey, original))
}

// This hook changes real stored catalog bytes immediately before the real
// owner's transaction. It exercises the comparison race; it does not simulate
// a successful rotation, its checkpoint or an independent view.
type familyCommitProbe struct {
	*authoritydb.DB
	before func()
}

func (p *familyCommitProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if p.before != nil {
		before := p.before
		p.before = nil
		before()
	}
	return p.DB.UpdateContext(ctx, tx)
}

func TestNoSQLFamilyAppendCatalogRace(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			owner, _, config := familyFixture(t, driver)
			initializeFamily(t, owner, config)
			probe := &familyCommitProbe{DB: owner}
			family, err := ledger.OpenLocalNoSQLFamily(context.Background(), probe, config)
			require.NoError(t, err)
			journal, err := family.Journal(context.Background(), 1, 65535, 65535)
			require.NoError(t, err)
			entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 0})
			require.NoError(t, err)
			builds := 0
			build := func(uint64) ([]byte, []byte, error) {
				builds++
				return entry, []byte("public"), nil
			}
			validate := func(uint64, []byte) error { return nil }
			_, err = journal.AppendAuthorizedIssuance([32]byte{1}, build, validate)
			require.NoError(t, err)
			probe.before = func() {
				raw, err := owner.Get(familyTestTable, familyTestKey)
				require.NoError(t, err)
				binary.BigEndian.PutUint16(raw[61:63], 2)
				require.NoError(t, owner.Set(familyTestTable, familyTestKey, raw))
			}
			_, err = journal.AppendAuthorizedIssuance([32]byte{2}, build, validate)
			require.ErrorIs(t, err, ledger.ErrClosedJournal)
			require.Equal(t, 2, builds)
			state, err := journal.State()
			require.NoError(t, err)
			require.Equal(t, uint64(1), state.Size)
			_, _, _, found, err := journal.LookupIssuance([32]byte{2}, 65535, 65535)
			require.NoError(t, err)
			require.False(t, found)
			// Previously durable results remain readable without building again.
			index, err := journal.AppendAuthorizedIssuance([32]byte{1}, build, validate)
			require.NoError(t, err)
			require.Zero(t, index)
			require.Equal(t, 2, builds)
		})
	}
}

func TestNoSQLFamilyConcurrentSelection(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			owner, _, config := familyFixture(t, driver)
			family := initializeFamily(t, owner, config)
			entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 0})
			require.NoError(t, err)
			var wg sync.WaitGroup
			type result struct {
				id  byte
				err error
			}
			results := make(chan result, 4)
			for i := byte(1); i <= 4; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					journal, err := family.Journal(context.Background(), 1, 65535, 65535)
					if err == nil {
						_, err = journal.AppendAuthorizedIssuance([32]byte{i},
							func(uint64) ([]byte, []byte, error) { return entry, []byte{i}, nil },
							func(uint64, []byte) error { return ledger.ErrConflict })
					}
					results <- result{id: i, err: err}
				}()
			}
			wg.Wait()
			close(results)
			journal, err := family.Journal(context.Background(), 1, 65535, 65535)
			require.NoError(t, err)
			var successes uint64
			for result := range results {
				_, _, _, found, err := journal.LookupIssuance([32]byte{result.id}, 65535, 65535)
				require.NoError(t, err)
				if result.err == nil {
					successes++
					require.True(t, found)
				} else {
					// The contract permits a refusal with no effect, not an
					// obligation that every concurrent request succeeds.
					require.ErrorIs(t, result.err, database.ErrTransactionConflict)
					require.False(t, errors.Is(result.err, ledger.ErrUncertain))
					require.False(t, found)
				}
			}
			require.Positive(t, successes)
			state, err := journal.State()
			require.NoError(t, err)
			require.Equal(t, successes, state.Size)
		})
	}
}
