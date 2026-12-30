// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// Concurrent requests need not force a signature after a proven pre-departure
// abandonment. Both valid terminal outcomes must retain exact effect evidence.
func assertACMERaceAbandoned(t *testing.T, f *preparedACMEFixture, order *acme.Order, csr *x509.CertificateRequest, finalizeURL string) {
	t.Helper()
	require.Equal(t, acme.StatusInvalid, order.Status)
	require.Empty(t, order.CertificateID)
	require.NotNil(t, order.Error)
	require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", order.Error.Type)
	assertNoEffect := func() {
		_, err := f.issuer.store.ByIntent(registry.ACME,
			sha256.Sum256([]byte(order.ID)), sha256.Sum256([]byte(order.AccountID)))
		require.ErrorIs(t, err, registry.ErrMissing)
		_, err = f.db.GetClassicLocalSignedResult(t.Context(), order.ID)
		require.True(t, database.IsErrNotFound(err), "expected absent signed result, got %v", err)
	}
	assertNoEffect()
	err := f.public.client.FinalizeOrderContext(t.Context(), finalizeURL, csr)
	var refusal *acme.Error
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", refusal.Type)
	assertNoEffect()
	t.Log("proven pre-departure abandonment: no registry reservation, result or repeat effect")
}

func TestBoundACMEAbandonedRaceTerminal(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
			f.reserveOnly(t)
			public, err := f.public.client.GetOrderContext(t.Context(), f.public.location)
			require.NoError(t, err)
			stored, err := f.db.GetOrder(t.Context(), f.order.ID)
			require.NoError(t, err)
			assertACMERaceAbandoned(t, &f, stored, f.csr, public.FinalizeURL)
		})
	}
}
