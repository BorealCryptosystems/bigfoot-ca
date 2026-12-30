//go:build go1.27

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// This barrier delegates every read and write to the real store. It schedules
// the competing publication immediately before the first publisher reads quota.
type classicPublicationReadBarrier struct {
	*classicTerminalPublicationFailure
	beforeQuota func()
}

func (b *classicPublicationReadBarrier) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	if bytes.Equal(bucket, orderV3AccountQuotaTable) && b.beforeQuota != nil {
		run := b.beforeQuota
		b.beforeQuota = nil
		run()
	}
	return b.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

func TestClassicPublicationConcurrentQuota(t *testing.T) {
	for _, scenario := range []string{"published", "missing-certificate", "quota-underflow"} {
		t.Run(scenario, func(t *testing.T) {
			testClassicTerminalPublication(t, func(store *DB, orderID string) {
				underlying := store.db
				defer func() { store.db = underlying }()
				peer := *store
				before, err := store.GetOrder(t.Context(), orderID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusProcessing, before.Status)
				quotaKey, err := orderV3AccountQuotaKey(before.AccountID, "acme")
				require.NoError(t, err)
				quotaBefore, err := underlying.Get(orderV3AccountQuotaTable, quotaKey)
				require.NoError(t, err)
				var published *acme.Order
				var certificateRaw []byte
				barrier := &classicPublicationReadBarrier{
					classicTerminalPublicationFailure: &classicTerminalPublicationFailure{DB: underlying},
				}
				barrier.beforeQuota = func() {
					if scenario == "quota-underflow" {
						var quota orderV3AccountQuota
						require.NoError(t, json.Unmarshal(quotaBefore, &quota))
						quota.Active = 0
						wire, err := json.Marshal(quota)
						require.NoError(t, err)
						require.NoError(t, underlying.Set(orderV3AccountQuotaTable, quotaKey, wire))
						return
					}
					var err error
					published, err = peer.PublishClassicLocalSignedResult(t.Context(), orderID)
					require.NoError(t, err)
					require.Equal(t, acme.StatusValid, published.Status)
					if scenario == "missing-certificate" {
						certificateRaw, err = underlying.Get(certTable, []byte(published.CertificateID))
						require.NoError(t, err)
						require.NoError(t, underlying.Del(certTable, []byte(published.CertificateID)))
					}
				}
				store.db = barrier
				result, err := store.PublishClassicLocalSignedResult(t.Context(), orderID)
				require.Nil(t, barrier.beforeQuota, "the competing action was not reached")
				require.Zero(t, barrier.failures, "stale publisher tried to write a certificate")
				if scenario == "published" {
					require.NoError(t, err)
					require.Equal(t, published.CertificateID, result.CertificateID)
				} else {
					require.ErrorContains(t, err, "quota counter underflow")
					require.Nil(t, result)
				}
				store.db = underlying
				if scenario == "quota-underflow" {
					unchanged, err := store.GetOrder(t.Context(), orderID)
					require.NoError(t, err)
					require.Equal(t, acme.StatusProcessing, unchanged.Status)
					require.Empty(t, unchanged.CertificateID)
					require.NoError(t, underlying.Set(orderV3AccountQuotaTable, quotaKey, quotaBefore))
				} else if scenario == "missing-certificate" {
					require.NoError(t, underlying.Set(certTable, []byte(published.CertificateID), certificateRaw))
				}
			})
		})
	}
}
