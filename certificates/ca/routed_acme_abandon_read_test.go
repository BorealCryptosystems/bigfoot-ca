// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// All reads and transitions use the real store. The callback inserts a real
// competing abandonment after the intent read, without inventing its result.
type abandonAfterIntentRead struct {
	*certdb.DB
	order string
	after func()
}

func (s *abandonAfterIntentRead) GetBounded(table, key []byte, limit int) ([]byte, error) {
	raw, err := s.DB.GetBounded(table, key, limit)
	if err == nil && s.after != nil && bytes.Equal(table, []byte("acme_classic_finalization")) && string(key) == s.order {
		after := s.after
		s.after = nil
		after()
	}
	return raw, err
}

func TestBoundACMEAbandonBetweenIntentReads(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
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
			err = order.ReconcileBoundFinalization(ctx, observer, f.instance.auth, f.prov)
			require.True(t, called, "the real abandonment must occur between the two reads")
			require.NoError(t, err)
			require.Equal(t, acme.StatusInvalid, order.Status)
			require.Empty(t, order.CertificateID)
			require.Error(t, f.db.BeginClassicLocalSigning(ctx, intent, digest))
			_, err = f.db.GetClassicLocalSignedResult(ctx, order.ID)
			require.Error(t, err)
		})
	}
}

// A corrupt intent or order is not a completed abandonment. Keep the actual
// read diagnostic privately, refuse publication, and retain processing state.
func TestBoundACMEIntentReadDiagnostic(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, table := range []string{"acme_classic_finalization", "acme_order_state_v3"} {
			t.Run(engine+"/"+table, func(t *testing.T) {
				f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
				f.reserveOnly(t)
				ctx := t.Context()
				order, err := f.db.GetOrder(ctx, f.order.ID)
				require.NoError(t, err)
				owner := f.instance.auth.GetDatabase().(*certdb.DB)
				bucket, key := []byte(table), []byte(order.ID)
				original, err := owner.Get(bucket, key)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, owner.Set(bucket, key, original)) })
				require.NoError(t, owner.Set(bucket, key, []byte("{")))
				var source error
				if table == "acme_order_state_v3" {
					_, source = f.db.GetOrder(ctx, order.ID)
				} else {
					_, _, source = f.db.GetClassicLocalFinalizationIntent(ctx, order.ID)
				}
				require.Error(t, source)
				err = order.ReconcileBoundFinalization(ctx, f.db, f.instance.auth, f.prov)
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.ErrorContains(t, problem.Cause(), source.Error())
				wire, err := json.Marshal(problem)
				require.NoError(t, err)
				require.NotContains(t, string(wire), table)
				require.NotContains(t, string(wire), source.Error())
				require.Equal(t, acme.StatusProcessing, order.Status)
				require.Empty(t, order.CertificateID)
				require.NoError(t, owner.Set(bucket, key, original))
				retained, err := f.db.GetOrder(ctx, order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusProcessing, retained.Status)
			})
		}
	}
}
