// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestBoundACMEReservationDiagnostic(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	prepared, err := f.instance.auth.PrepareACMEIssuer(t.Context(), f.binding, f.order.InitialPolicyJSON)
	require.NoError(t, err)
	serial, err := acmedb.NewClassicLocalSerial()
	require.NoError(t, err)
	intent := acme.ClassicLocalFinalizationIntent{
		Assignment: f.order.Assignment, OrderID: f.order.ID, AccountID: f.order.AccountID, ProvisionerID: f.order.ProvisionerID,
		CSR: acme.RoutedSignatureCSR{DER: f.csr.Raw}, Serial: serial, IssuerFingerprint: prepared.IssuerFingerprint(),
		CertificateDataJSON: prepared.CertificateData(),
	}
	store := f.instance.auth.GetDatabase().(*certdb.DB)
	table, key := []byte("acme_order_proof_reservation_v3"), []byte(f.order.ID)
	proof, err := store.Get(table, key)
	require.NoError(t, err)
	require.NoError(t, store.Del(table, key))
	refused, _, err := f.db.ReserveClassicLocalFinalization(t.Context(), intent)
	require.Nil(t, refused)
	require.ErrorIs(t, err, database.ErrNotFound, "storage cause must survive the reservation boundary")
	var public *acme.Error
	require.False(t, errors.As(err, &public), "storage failure must not become a definitive readiness refusal")
	_, absent := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.ErrorIs(t, absent, registry.ErrMissing)
	require.NoError(t, store.Set(table, key, proof))
	reserved, _, err := f.db.ReserveClassicLocalFinalization(t.Context(), intent)
	require.NoError(t, err)
	require.Equal(t, acme.StatusProcessing, reserved.Status)
	repeated, _, err := f.db.ReserveClassicLocalFinalization(t.Context(), intent)
	require.Nil(t, repeated)
	require.ErrorAs(t, err, &public)
	require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", public.Type)
}
