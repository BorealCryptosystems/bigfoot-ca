// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func deactivateBoundAccount(t *testing.T, db *acmedb.DB, id string) {
	t.Helper()
	account, err := db.GetAccount(t.Context(), id)
	require.NoError(t, err)
	account.Status = acme.StatusDeactivated
	require.NoError(t, db.UpdateAccount(t.Context(), account))
}

// Observation authorization and persistence of an already signed effect are
// separate: deactivation must deny delivery without deleting the original leaf.
func checkInactiveBoundResult(t *testing.T, db *acmedb.DB, store *registry.Store,
	client *ACMEClient, location string, original *acme.Order, raw []byte,
) {
	t.Helper()
	transport := &expiryResponseStatus{RoundTripper: client.client.Transport}
	require.NotNil(t, transport.RoundTripper)
	client.client.Transport = transport
	_, err := client.GetOrderContext(t.Context(), location)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
	require.Equal(t, int32(http.StatusUnauthorized), transport.status.Load())
	wire, err := json.Marshal(problem)
	require.NoError(t, err)
	require.NotContains(t, string(wire), original.AccountID)
	require.NotContains(t, string(wire), "acme_classic")
	retained, err := db.GetOrder(t.Context(), original.ID)
	require.NoError(t, err)
	require.Empty(t, retained.CertificateID)
	logged, err := retained.ToLog()
	require.NoError(t, err)
	if original.PoP == nil {
		require.Equal(t, acme.StatusProcessing, retained.Status)
		require.Contains(t, logged, `"issuerFinalization":"awaiting-verified-result"`)
	} else {
		// The PoP protocol invalidates delivery but retains a separate
		// incident journal and the original registry result.
		require.Equal(t, acme.StatusInvalid, retained.Status)
		require.NotNil(t, retained.Error)
		require.Contains(t, logged, `"issuerFinalization":"publication-refused"`)
	}
	reserved, err := store.ByIntent(registry.ACME,
		sha256.Sum256([]byte(original.ID)), sha256.Sum256([]byte(original.AccountID)))
	require.NoError(t, err)
	result, err := store.Receipt(reserved.ID)
	require.NoError(t, err)
	require.Equal(t, raw, result.Leaf)
	ids, _, err := store.Entries(registry.ByAccount(sha256.Sum256([]byte(original.AccountID))), 0, 10)
	require.NoError(t, err)
	require.Len(t, ids, 1)
}

func TestBoundACMEInactiveRecovery(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	f.interruptResult = errors.New("test interruption before ACME result persistence")
	var exact acme.ClassicLocalSignedResult
	f.checkResult = func(input acme.ClassicLocalSignedResult) { exact = input }
	f.sign(t, true)
	deactivateBoundAccount(t, f.db, f.order.AccountID)
	f.reopen(t)
	checkInactiveBoundResult(t, f.db, f.issuer.store, f.public.client, f.public.location, f.order, exact.ChainDER[0])
	err := f.order.ReconcileBoundFinalization(t.Context(), f.db, f.instance.auth, f.prov)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
}

func TestBoundPoPInactiveRecovery(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	raw, _ := f.cut(t, "before-journal")
	deactivateBoundAccount(t, f.db, f.order.AccountID)
	f.restart(t)
	checkInactiveBoundResult(t, f.db, f.issuer.store, f.client, f.location, f.order, raw[0])
}
