// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/stretchr/testify/require"
)

// The internal path preserves the diagnostic suppressed by the public API.
// Real requests share the same NoSQL owner and real signing authority.
func TestBoundPoPConcurrentSDK(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPoPBackendFixture(t, mlkem.MLKEM768, true, engine)
			p, err := f.instance.auth.LoadProvisionerByID(f.order.ProvisionerID)
			require.NoError(t, err)
			prov := p.(*provisioner.ACME)
			raceACMEFinalization(t, func() error {
				order, err := f.db.GetOrder(t.Context(), f.order.ID)
				if err != nil {
					return err
				}
				return order.FinalizePoP(t.Context(), f.db, f.instance.auth, prov)
			})
			stored, err := f.db.GetOrder(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusValid, stored.Status)
			cert, err := f.db.GetCertificate(t.Context(), stored.CertificateID)
			require.NoError(t, err)
			require.Equal(t, f.spki, cert.Leaf.RawSubjectPublicKeyInfo)
			singleACMEReceipt(t, f.issuer, stored, cert.Leaf)
		})
	}
}

// Observation of a reserved order must not diagnose a failed effect while
// the same owner still has a live finalizer, including before signing claim.
func TestBoundPoPActiveReservation(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	f.afterReserve = func() {
		_, err := f.db.RecoverBoundPoPOrder(t.Context(), f.order.AccountID+"other", f.order.ProvisionerID, f.order.ID, f.instance.auth)
		require.Error(t, err)
		require.NotErrorIs(t, err, acme.ErrPoPFinalizerActive)
		_, err = f.db.RecoverBoundPoPOrder(t.Context(), f.order.AccountID, f.order.ProvisionerID, f.order.ID, f.instance.auth)
		require.ErrorIs(t, err, acme.ErrPoPFinalizerActive)
		current, err := f.client.GetOrderContext(t.Context(), f.location)
		require.NoError(t, err)
		require.Equal(t, acme.StatusProcessing, current.Status)
	}
	f.cut(t, "after-claim")
}
