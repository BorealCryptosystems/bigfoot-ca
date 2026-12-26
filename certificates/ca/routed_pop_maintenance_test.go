// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/stretchr/testify/require"
)

func TestRoutedPoPMaintenance(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, phase := range []string{"issued", "uncertain"} {
			t.Run(engine+"/"+phase, func(t *testing.T) {
				f := newPoPBackendFixture(t, mlkem.MLKEM768, true, engine)
				if phase == "issued" {
					public, err := f.client.GetOrderContext(t.Context(), f.location)
					require.NoError(t, err)
					require.NoError(t, f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL))
				} else {
					f.cut(t, "after-claim")
				}
				before, err := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				_, err = f.db.CleanupOrderV3OrphanDetails(t.Context(), 64)
				require.NoError(t, err)
				_, err = f.db.CleanupRetainedOrdersV3(t.Context(), 64)
				require.NoError(t, err)
				after, err := f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				require.Equal(t, before, after)
				require.NoError(t, f.instance.Stop())
				cfg := f.instance.config
				maintenancetest.PrivateDirectory(t, filepath.Dir(cfg.DB.DataSource))
				require.NoError(t, AuditOrderV3CompactIndexOffline(t.Context(), cfg, false, nil))
				bucket := []byte("acme_account_order_page_v3")
				store, closeStore := openRoutedMaintenanceStore(t, cfg.DB)
				entries, err := store.List(bucket)
				require.NoError(t, err)
				require.Len(t, entries, 1)
				key := bytes.Clone(entries[0].Key)
				original := bytes.Clone(entries[0].Value)
				require.NoError(t, store.Del(bucket, key))
				closeStore()
				require.Error(t, AuditOrderV3CompactIndexOffline(t.Context(), cfg, false, nil))
				require.NoError(t, AuditOrderV3CompactIndexOffline(t.Context(), cfg, true, nil))
				require.NoError(t, AuditOrderV3CompactIndexOffline(t.Context(), cfg, false, nil))
				store, closeStore = openRoutedMaintenanceStore(t, cfg.DB)
				repaired, err := store.Get(bucket, key)
				require.NoError(t, err)
				require.Equal(t, original, repaired)
				require.NoError(t, store.Set(bucket, key, []byte("malformed")))
				closeStore()
				require.Error(t, AuditOrderV3CompactIndexOffline(t.Context(), cfg, true, nil))
				store, closeStore = openRoutedMaintenanceStore(t, cfg.DB)
				untouched, err := store.Get(bucket, key)
				require.NoError(t, err)
				require.Equal(t, []byte("malformed"), untouched)
				require.NoError(t, store.Set(bucket, key, original))
				offline, err := acmedb.NewForOfflineV3IndexAudit(t.Context(), store, "", nil)
				require.NoError(t, err)
				restored, err := offline.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				require.Equal(t, before, restored)
				closeStore()
				f.restart(t)
				public, err := f.client.GetOrderContext(t.Context(), f.location)
				require.NoError(t, err)
				if phase == "issued" {
					require.Equal(t, acme.StatusValid, public.Status)
					require.Equal(t, before.CertificateID, restored.CertificateID)
				} else {
					require.Equal(t, acme.StatusProcessing, public.Status)
					require.Empty(t, public.CertificateURL)
				}
			})
		}
	}
}

func openRoutedMaintenanceStore(t *testing.T, cfg *certdb.Config) (*certdb.DB, func()) {
	t.Helper()
	store, err := certdb.OpenForRole(cfg)
	require.NoError(t, err)
	closed := false
	closeStore := func() {
		t.Helper()
		if !closed {
			closed = true
			require.NoError(t, store.Shutdown())
		}
	}
	t.Cleanup(closeStore)
	return store, closeStore
}
