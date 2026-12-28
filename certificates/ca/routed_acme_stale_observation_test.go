// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/stretchr/testify/require"
)

// A real observer can retain a processing snapshot while another observer
// commits the safe refusal. Refresh must report that durable terminal state.
func TestBoundACMEStaleProcessingObservation(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
			f.reserveOnly(t)
			stale, err := f.db.GetOrder(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusProcessing, stale.Status)
			aborted, err := f.db.AbortClassicLocalBeforeSigning(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusInvalid, aborted.Status)
			require.NoError(t, stale.UpdateStatus(t.Context(), f.db))
			require.Equal(t, acme.StatusInvalid, stale.Status)
			require.Empty(t, stale.CertificateID)
			require.Equal(t, aborted.Error.Type, stale.Error.Type)
		})
	}
}

// Assert the actual routed store exposes the observer used by UpdateStatus.
var _ interface {
	RefreshClassicProcessingV3(context.Context, string, string, string) (*acme.Order, error)
} = (*acmedb.DB)(nil)

// The initial order snapshot is processing. A real store transition occurs
// during Check's intent read, so only the bounded terminal reread can succeed.
func TestBoundACMEObservationDuringIntentCheck(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, entry := range []string{"refresh", "status"} {
			t.Run(engine+"/"+entry, func(t *testing.T) {
				f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
				intent, digest := f.reserveOnly(t)
				ctx := t.Context()
				order, err := f.db.GetOrder(ctx, f.order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusProcessing, order.Status)
				store := &abandonAfterIntentRead{
					DB:    f.instance.auth.GetDatabase().(*certdb.DB),
					order: order.ID,
				}
				observer, err := acmedb.New(store)
				require.NoError(t, err)
				called := false
				store.after = func() {
					terminal, err := f.db.AbortClassicLocalBeforeSigning(ctx, order.ID)
					require.NoError(t, err)
					require.Equal(t, acme.StatusInvalid, terminal.Status)
					called = true
				}
				if entry == "refresh" {
					order, err = observer.RefreshClassicProcessingV3(ctx, order.ID, order.AccountID, order.ProvisionerID)
				} else {
					err = order.UpdateStatus(ctx, observer)
				}
				require.True(t, called)
				require.NoError(t, err)
				require.Equal(t, acme.StatusInvalid, order.Status)
				require.Empty(t, order.CertificateID)
				require.Error(t, f.db.BeginClassicLocalSigning(ctx, intent, digest))
				_, err = f.db.GetClassicLocalSignedResult(ctx, order.ID)
				require.Error(t, err)
			})
		}
	}
}

// Corruption is written to the real store after the first intent read.
// An unchanged processing order must never hide the Check diagnostic.
func TestBoundACMEObservationIntentDiagnostic(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, defect := range []string{"corrupt", "missing"} {
			for _, entry := range []string{"refresh", "status"} {
				t.Run(engine+"/"+defect+"/"+entry, func(t *testing.T) {
					f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
					f.reserveOnly(t)
					ctx := t.Context()
					order, err := f.db.GetOrder(ctx, f.order.ID)
					require.NoError(t, err)
					require.Equal(t, acme.StatusProcessing, order.Status)
					owner := f.instance.auth.GetDatabase().(*certdb.DB)
					table, key := []byte("acme_classic_finalization"), []byte(order.ID)
					original, err := owner.Get(table, key)
					require.NoError(t, err)
					t.Cleanup(func() { require.NoError(t, owner.Set(table, key, original)) })
					store := &abandonAfterIntentRead{DB: owner, order: order.ID}
					observer, err := acmedb.New(store)
					require.NoError(t, err)
					called := false
					store.after = func() {
						if defect == "corrupt" {
							require.NoError(t, owner.Set(table, key, []byte("{")))
						} else {
							require.NoError(t, owner.Del(table, key))
						}
						called = true
					}
					if entry == "refresh" {
						observed, observeErr := observer.RefreshClassicProcessingV3(ctx, order.ID, order.AccountID, order.ProvisionerID)
						require.Nil(t, observed)
						err = observeErr
					} else {
						err = order.UpdateStatus(ctx, observer)
					}
					require.True(t, called)
					require.Error(t, err)
					require.ErrorContains(t, err, "local classic intent differs from order")
					require.Equal(t, acme.StatusProcessing, order.Status)
					require.Empty(t, order.CertificateID)
					require.NoError(t, owner.Set(table, key, original))
					persisted, err := f.db.GetOrder(ctx, order.ID)
					require.NoError(t, err)
					require.Equal(t, acme.StatusProcessing, persisted.Status)
				})
			}
		}
	}
}

func TestBoundACMEObservationCompletedResult(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
			var processing *acme.Order
			f.checkResult = func(acme.ClassicLocalSignedResult) {
				var err error
				processing, err = f.db.GetOrder(t.Context(), f.order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusProcessing, processing.Status)
			}
			f.sign(t, true)
			require.NotNil(t, processing)
			observed, err := f.db.RefreshClassicProcessingV3(t.Context(), processing.ID, processing.AccountID, processing.ProvisionerID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusValid, observed.Status)
			require.Equal(t, f.order.CertificateID, observed.CertificateID)
			require.NoError(t, processing.UpdateStatus(t.Context(), f.db))
			require.Equal(t, observed.CertificateID, processing.CertificateID)
			cert, err := f.db.GetCertificate(t.Context(), observed.CertificateID)
			require.NoError(t, err)
			singleACMEReceipt(t, f.issuer, observed, cert.Leaf)
		})
	}
}
