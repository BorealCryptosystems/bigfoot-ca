// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyOpening(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			require.NoError(t, x.viewOwner.Shutdown())
			x.viewOwner = nil
			// Opening exercises a valid configuration without a public server;
			// URI derivation is covered by the selector's separate real-peer test.
			x.cfg.MTC.Public, x.cfg.MTC.LDP = nil, nil
			adapter, err := acmeNoSQL.New(x.owner)
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, view, err := openMTCLocalFamilyRuntime(ctx, x.cfg, adapter, x.options, x.owner)
			require.ErrorIs(t, err, context.Canceled)
			require.Nil(t, view)
			_, view, err = openMTCLocalFamilyRuntime(nil, x.cfg, adapter, x.options, x.owner)
			require.Error(t, err)
			require.Nil(t, view)
			original := x.cfg.MTC.ViewStore.DataSource
			missing := filepath.Join(t.TempDir(), "missing-view")
			x.cfg.MTC.ViewStore.DataSource = missing
			_, view, err = openMTCLocalFamilyRuntime(t.Context(), x.cfg, adapter, x.options, x.owner)
			require.Error(t, err)
			require.Nil(t, view)
			_, err = os.Lstat(missing)
			require.ErrorIs(t, err, os.ErrNotExist)
			x.cfg.MTC.ViewStore.DataSource = original
			foreign := openFamilyInitStore(t, &authoritydb.Config{
				Type: driver, DataSource: filepath.Join(t.TempDir(), "foreign"),
			})
			foreignAdapter, err := acmeNoSQL.New(foreign)
			require.NoError(t, err)
			_, view, err = openMTCLocalFamilyRuntime(t.Context(), x.cfg, foreignAdapter, x.options, x.owner)
			require.Error(t, err)
			require.Nil(t, view)
			// A second legitimate view has the same tables and key identities,
			// but belongs to a different family domain. Shape alone is not trust.
			foreignCfg := *x.cfg
			foreignMTC := *x.cfg.MTC
			foreignView := *x.cfg.MTC.ViewStore
			foreignView.DataSource = filepath.Join(t.TempDir(), "foreign-view")
			foreignMTC.ViewStore = &foreignView
			foreignCfg.MTC = &foreignMTC
			_, err = prepareNewLocalMTCFamily(&foreignCfg)
			require.NoError(t, err)
			_, view, err = openMTCLocalFamilyRuntime(t.Context(), &foreignCfg, adapter, x.options, x.owner)
			require.Error(t, err)
			require.Nil(t, view)
			view, err = authoritydb.OpenForRole(&foreignView)
			require.NoError(t, err)
			require.NoError(t, view.Shutdown())
			// An empty foreign table must be noticed. Failure must release the
			// physical handle so it can be reopened without a lock timeout.
			view, err = authoritydb.OpenForRole(x.cfg.MTC.ViewStore)
			require.NoError(t, err)
			require.NoError(t, view.CreateTable([]byte("foreign_empty")))
			require.NoError(t, view.Shutdown())
			_, view, err = openMTCLocalFamilyRuntime(t.Context(), x.cfg, adapter, x.options, x.owner)
			require.Error(t, err)
			require.Nil(t, view)
			view, err = authoritydb.OpenForRole(x.cfg.MTC.ViewStore)
			require.NoError(t, err)
			require.NoError(t, view.DeleteTable([]byte("foreign_empty")))
			require.NoError(t, view.Shutdown())
			// A late role/options error closes the view and leaves ACME unbound.
			invalid := x.options
			invalid.ProvisionerID = "foreign"
			_, view, err = openMTCLocalFamilyRuntime(t.Context(), x.cfg, adapter, invalid, x.owner)
			require.Error(t, err)
			require.Nil(t, view)
			selected, view, err := openMTCLocalFamilyRuntime(t.Context(), x.cfg, adapter, x.options, x.owner)
			require.NoError(t, err)
			x.viewOwner = view
			require.Same(t, x.owner, selected.owner)
			require.Error(t, adapter.BindMTCFamily(t.Context(), selected.family), "opening must bind ACME exactly once")
			opened, _, err := selected.current(t.Context())
			require.NoError(t, err)
			require.NoError(t, opened.Close())
			require.Zero(t, x.guardCalls.Load())
			require.Zero(t, x.mirrorCalls.Load())
			require.NoError(t, x.viewOwner.Shutdown())
			x.viewOwner = nil
			// Already-bound ACME refuses a second attachment and releases its
			// newly opened view even though all on-disk checks succeeded.
			_, view, err = openMTCLocalFamilyRuntime(t.Context(), x.cfg, adapter, x.options, x.owner)
			require.Error(t, err)
			require.Nil(t, view)
			x.viewOwner, err = authoritydb.OpenForRole(x.cfg.MTC.ViewStore)
			require.NoError(t, err)
		})
	}
}
