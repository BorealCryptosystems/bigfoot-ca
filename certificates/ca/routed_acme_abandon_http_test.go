// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql/database"
)

type boundedAbandonStore interface {
	database.DB
	database.ContextUpdater
	database.ContextBoundedReader
	database.ContextPager
	database.ContextReader
	database.ContextLister
	GetBounded([]byte, []byte, int) ([]byte, error)
	ListPage([]byte, []byte, int, int) ([]*database.Entry, error)
}

// The transaction commits in the real driver. The hook then lets a real
// authenticated GET complete before the original request attempts departure.
// No result or database error is substituted.
type abandonAfterReserve struct {
	boundedAbandonStore
	mu    sync.Mutex
	after func()
}

// Preserve native capability discovery through the observation wrapper.
func (s *abandonAfterReserve) NoSQLDB() database.DB {
	return s.boundedAbandonStore
}

func (s *abandonAfterReserve) arm(after func()) {
	s.mu.Lock()
	s.after = after
	s.mu.Unlock()
}

func (s *abandonAfterReserve) Update(tx *database.Tx) error {
	return s.afterCommit(tx, s.boundedAbandonStore.Update(tx))
}

func (s *abandonAfterReserve) UpdateContext(ctx context.Context, tx *database.Tx) error {
	return s.afterCommit(tx, s.boundedAbandonStore.UpdateContext(ctx, tx))
}

func (s *abandonAfterReserve) afterCommit(tx *database.Tx, err error) error {
	if err != nil {
		return err
	}
	for _, op := range tx.Operations {
		if op.Cmd != database.Set || !bytes.Equal(op.Bucket, []byte("acme_classic_finalization")) {
			continue
		}
		s.mu.Lock()
		after := s.after
		s.after = nil
		s.mu.Unlock()
		if after != nil {
			after()
		}
		break
	}
	return nil
}

func TestBoundACMEFinalizeAbandonmentHTTP(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, competingRead := range []bool{false, true} {
			label := "existing-reservation"
			if competingRead {
				label = "between-reserve-and-begin"
			}
			t.Run(engine+"/"+label, func(t *testing.T) {
				var observed *abandonAfterReserve
				f := newPreparedACMEOwnerFixture(t, decision.Allow, decision.Allow, nil, engine, func(owner *certdb.DB) {
					actual, ok := owner.DB.(boundedAbandonStore)
					require.True(t, ok)
					observed = &abandonAfterReserve{boundedAbandonStore: actual}
					owner.DB = observed
				})
				ctx := t.Context()
				ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
				require.NoError(t, err)
				transport := &expiryResponseStatus{RoundTripper: f.public.client.client.Transport}
				f.public.client.client.Transport = transport
				readResult := make(chan error, 1)
				if competingRead {
					observed.arm(func() {
						order, err := f.public.client.GetOrderContext(ctx, f.public.location)
						if err == nil && (order.Status != acme.StatusInvalid || order.CertificateURL != "") {
							err = fmt.Errorf("unexpected competing observation: %s", order.Status)
						}
						readResult <- err
					})
				} else {
					f.reserveOnly(t)
				}
				err = f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, f.csr)
				if competingRead {
					select {
					case observedError := <-readResult:
						require.NoError(t, observedError)
					default:
						t.Fatal("reservation interleaving did not execute")
					}
				}
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", problem.Type)
				require.Equal(t, int32(http.StatusForbidden), transport.status.Load())
				require.Contains(t, problem.Detail, "abandoned")
				require.NotContains(t, problem.Detail, "uncertain")
				stored, err := f.db.GetOrder(ctx, f.order.ID)
				require.NoError(t, err)
				require.Equal(t, acme.StatusInvalid, stored.Status)
				require.Empty(t, stored.CertificateID)
				_, err = f.issuer.store.ByIntent(registry.ACME,
					sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				_, err = f.db.GetClassicLocalSignedResult(ctx, f.order.ID)
				require.Error(t, err)
			})
		}
	}
}

// A storage failure after reservation is not evidence of a terminal refusal.
// The driver is real; only the durable intent is removed at the observed cut.
func TestBoundACMEFailedDepartureNotAbandoned(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			var observed *abandonAfterReserve
			var owner *certdb.DB
			f := newPreparedACMEOwnerFixture(t, decision.Allow, decision.Allow, nil, engine, func(store *certdb.DB) {
				owner = store
				actual, ok := store.DB.(boundedAbandonStore)
				require.True(t, ok)
				observed = &abandonAfterReserve{boundedAbandonStore: actual}
				store.DB = observed
			})
			ctx := t.Context()
			ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
			require.NoError(t, err)
			transport := &expiryResponseStatus{RoundTripper: f.public.client.client.Transport}
			f.public.client.client.Transport = transport
			var intent acme.ClassicLocalFinalizationIntent
			var digest [32]byte
			var intentRaw []byte
			cutResult := make(chan error, 1)
			observed.arm(func() {
				var err error
				intent, digest, err = f.db.GetClassicLocalFinalizationIntent(ctx, f.order.ID)
				if err == nil {
					intentRaw, err = owner.Get([]byte("acme_classic_finalization"), []byte(f.order.ID))
				}
				if err == nil {
					err = owner.Del([]byte("acme_classic_finalization"), []byte(f.order.ID))
				}
				cutResult <- err
			})
			err = f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, f.csr)
			select {
			case cutError := <-cutResult:
				require.NoError(t, cutError)
			default:
				t.Fatal("durable reservation cut did not execute")
			}
			var problem *acme.Error
			require.ErrorAs(t, err, &problem)
			require.Equal(t, "urn:ietf:params:acme:error:serverInternal", problem.Type)
			require.Equal(t, int32(http.StatusInternalServerError), transport.status.Load())
			require.NotContains(t, problem.Detail, "abandoned")
			require.NotContains(t, problem.Detail, "intent")
			require.ErrorIs(t, f.db.BeginClassicLocalSigning(ctx, intent, digest), database.ErrNotFound)
			require.NoError(t, owner.Set([]byte("acme_classic_finalization"), []byte(f.order.ID), intentRaw))
			stored, err := f.db.GetOrder(ctx, f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusProcessing, stored.Status)
			require.Empty(t, stored.CertificateID)
			_, err = f.issuer.store.ByIntent(registry.ACME,
				sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
			require.ErrorIs(t, err, registry.ErrMissing)
		})
	}
}
