// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql/database"
)

func (f *preparedACMEFixture) reserveOnly(t *testing.T) (acme.ClassicLocalFinalizationIntent, [32]byte) {
	t.Helper()
	prepared, err := f.instance.auth.PrepareACMEIssuer(t.Context(), f.binding, f.order.InitialPolicyJSON)
	require.NoError(t, err)
	serial, err := acmedb.NewClassicLocalSerial()
	require.NoError(t, err)
	intent := acme.ClassicLocalFinalizationIntent{
		Assignment:          f.order.Assignment,
		OrderID:             f.order.ID,
		AccountID:           f.order.AccountID,
		ProvisionerID:       f.order.ProvisionerID,
		CSR:                 acme.RoutedSignatureCSR{DER: f.csr.Raw},
		IssuerFingerprint:   prepared.IssuerFingerprint(),
		Serial:              serial,
		CertificateDataJSON: prepared.CertificateData(),
	}
	_, digest, err := f.db.ReserveClassicLocalFinalization(t.Context(), intent)
	require.NoError(t, err)
	return intent, digest
}

func TestBoundACMEReservationRecovery(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
			intent, digest := f.reserveOnly(t)
			f.reopen(t)
			for range 2 {
				order, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
				require.NoError(t, err)
				require.Equal(t, acme.StatusInvalid, order.Status)
				require.Empty(t, order.CertificateURL)
				err = f.public.client.FinalizeOrderContext(t.Context(), order.FinalizeURL, f.csr)
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", problem.Type)
			}
			// The original delayed producer cannot pass its mandatory departure.
			require.Error(t, f.db.BeginClassicLocalSigning(t.Context(), intent, digest))
			_, err := f.issuer.store.ByIntent(registry.ACME,
				sha256.Sum256([]byte(intent.OrderID)), sha256.Sum256([]byte(intent.AccountID)))
			require.ErrorIs(t, err, registry.ErrMissing)
			_, err = f.db.GetClassicLocalSignedResult(t.Context(), intent.OrderID)
			require.True(t, database.IsErrNotFound(err), "expected absent signed result, got %v", err)
		})
	}
}

// The real stores serialize the departure and abandonment using the same
// comparisons. A late producer cannot win after abandonment, and a successful
// departure can never be erased by the observer.
func TestBoundACMEAbortDepartureRace(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for iteration := range 3 {
			t.Run(fmt.Sprintf("%s/%d", engine, iteration), func(t *testing.T) {
				f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
				intent, digest := f.reserveOnly(t)
				start := make(chan struct{})
				begun, aborted := make(chan error, 1), make(chan error, 1)
				go func() {
					<-start
					begun <- f.db.BeginClassicLocalSigning(t.Context(), intent, digest)
				}()
				go func() {
					<-start
					_, err := f.db.AbortClassicLocalBeforeSigning(t.Context(), intent.OrderID)
					aborted <- err
				}()
				close(start)
				beginErr, abortErr := <-begun, <-aborted
				require.NotEqual(t, beginErr == nil, abortErr == nil,
					"exactly one transition must commit: begin=%v abort=%v", beginErr, abortErr)
				order, err := f.db.GetOrder(t.Context(), intent.OrderID)
				require.NoError(t, err)
				if beginErr == nil {
					require.Equal(t, acme.StatusProcessing, order.Status)
					_, err = f.db.AbortClassicLocalBeforeSigning(t.Context(), intent.OrderID)
					require.ErrorIs(t, err, acme.ErrClassicLocalAbortUnproven)
				} else {
					require.Equal(t, acme.StatusInvalid, order.Status)
				}
				require.Error(t, f.db.BeginClassicLocalSigning(t.Context(), intent, digest))
				_, err = f.issuer.store.ByIntent(registry.ACME,
					sha256.Sum256([]byte(intent.OrderID)), sha256.Sum256([]byte(intent.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
			})
		}
	}
}

func TestBoundACMEConcurrentAbandonment(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
			f.reserveOnly(t)
			start := make(chan struct{})
			results := make(chan error, 8)
			for range 8 {
				go func() {
					<-start
					order, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
					if err == nil && order.Status != acme.StatusInvalid {
						err = fmt.Errorf("unexpected terminal state: %s", order.Status)
					}
					results <- err
				}()
			}
			close(start)
			var failures []error
			for range 8 {
				failures = append(failures, <-results)
			}
			require.NoError(t, errors.Join(failures...))
		})
	}
}
