// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	driver "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestClassicTerminalObservation(t *testing.T) {
	store := newEABAccountTestDB(t)
	ctx := t.Context()
	account := newBoundAccountTestAccount(t, "provisioner")
	require.NoError(t, store.CreateAccount(ctx, account))
	order, authorizations := newReplacementTestOrder(account)
	assignment := orderAssignment()
	order.Replaces = ""
	order.Assignment = &assignment
	order.InitialPolicyJSON = orderPolicyFixture(t)
	require.NoError(t, store.CreateBoundOrder(ctx, order, authorizations))
	prior, err := store.loadOrderV3(ctx, order.ID)
	require.NoError(t, err)
	cause := errors.New("original observation diagnostic")
	current, err := store.refreshClassicTerminal(ctx, prior, cause)
	require.ErrorIs(t, err, cause)
	require.Nil(t, current)

	order.Status = acme.StatusInvalid
	order.Error = acme.NewError(acme.ErrorOrderNotReadyType, "finalization was not authorized")
	require.NoError(t, store.UpdateOrder(ctx, order))
	before, err := store.loadOrderV3(ctx, order.ID)
	require.NoError(t, err)
	current, err = store.refreshClassicTerminal(ctx, prior, cause)
	require.NoError(t, err)
	require.Equal(t, acme.StatusInvalid, current.Status)
	require.Equal(t, prior.AccountID, current.AccountID)
	require.Equal(t, prior.ProvisionerID, current.ProvisionerID)
	require.Equal(t, prior.Assignment, current.Assignment)
	require.Empty(t, current.CertificateID)
	after, err := store.loadOrderV3(ctx, order.ID)
	require.NoError(t, err)
	require.Equal(t, before.coreRaw, after.coreRaw)
	require.Equal(t, before.stateRaw, after.stateRaw)

	changed := prior.clone()
	changed.coreRaw = append(append([]byte(nil), prior.coreRaw...), ' ')
	current, err = store.refreshClassicTerminal(ctx, changed, cause)
	require.ErrorIs(t, err, cause)
	require.Nil(t, current)

	current, err = store.RefreshClassicProcessingV3(ctx, order.ID, account.ID, account.ProvisionerID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusInvalid, current.Status)
	for _, scope := range [][2]string{
		{"foreign-account", account.ProvisionerID},
		{account.ID, "foreign-provisioner"},
	} {
		current, err = store.RefreshClassicProcessingV3(ctx, order.ID, scope[0], scope[1])
		require.Error(t, err)
		require.Nil(t, current)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	current, err = store.refreshClassicTerminal(cancelled, prior, cause)
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, current)
	current, err = store.RefreshClassicProcessingV3(cancelled, order.ID, account.ID, account.ProvisionerID)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, current)
	current, err = store.RefreshClassicProcessingV3(nil, order.ID, account.ID, account.ProvisionerID)
	require.Error(t, err)
	require.Nil(t, current)

	require.NoError(t, store.db.Set(orderCoreV3Table, []byte(order.ID), []byte("{")))
	current, err = store.refreshClassicTerminal(ctx, prior, cause)
	require.ErrorIs(t, err, cause)
	require.ErrorContains(t, err, "invalid ACME order core")
	require.Nil(t, current)
	current, err = store.RefreshClassicProcessingV3(ctx, order.ID, account.ID, account.ProvisionerID)
	require.Error(t, err)
	require.Nil(t, current)
}

// An unassigned ready order can acquire a valid MTC binding without changing
// its immutable core. A classic terminal observer must refuse that transition.
func TestClassicTerminalObservationRejectsMTC(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			backend, err := driver.New(engine, filepath.Join(t.TempDir(), "orders.db"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, backend.Close()) })
			store, err := newMTCOrderTestDB(t, backend)
			require.NoError(t, err)
			ctx := t.Context()
			order := prepareMTCOrder(t, store, acme.StatusReady)
			require.NoError(t, store.CreateOrder(ctx, order))
			prior, err := store.loadOrderV3(ctx, order.ID)
			require.NoError(t, err)
			binding := acme.MTCOrderBinding{
				RequestID: sha256.Sum256([]byte("request")),
				CSRHash:   sha256.Sum256([]byte("csr")),
			}
			_, err = store.ReserveMTCOrder(ctx, order.ID, order.AccountID, order.ProvisionerID, binding)
			require.NoError(t, err)
			// Prepare a terminal MTC row with the real atomic store encoder.
			// This is a store-boundary fixture, not an MTC issuance test.
			old, err := store.loadOrderV3(ctx, order.ID)
			require.NoError(t, err)
			terminal := old.clone()
			terminal.Status = acme.StatusInvalid
			terminal.Error = acme.NewError(acme.ErrorOrderNotReadyType, "request rejected")
			require.NoError(t, store.setOrderV3Retention(ctx, terminal))
			tx := new(database.Tx)
			require.NoError(t, store.transitionOrderV3Tx(tx, old, terminal))
			require.NoError(t, store.db.Update(tx))
			current, err := store.loadOrderV3(ctx, order.ID)
			require.NoError(t, err)
			require.Equal(t, prior.coreRaw, current.coreRaw)
			require.NotNil(t, current.MTC)
			require.Equal(t, acme.StatusInvalid, current.Status)
			cause := errors.New("classic check rejected")
			observed, err := store.refreshClassicTerminal(ctx, prior, cause)
			require.ErrorIs(t, err, cause)
			require.Nil(t, observed)
		})
	}
}

// A terminal snapshot does not conceal an unreleased predecessor claim.
func TestClassicObservationReplacementDiagnostic(t *testing.T) {
	store := newEABAccountTestDB(t)
	ctx := t.Context()
	account := newBoundAccountTestAccount(t, "provisioner")
	require.NoError(t, store.CreateAccount(ctx, account))
	order, authzs := newReplacementTestOrder(account)
	require.NoError(t, store.CreateOrderReplacing(ctx, order, authzs, order.Replaces))
	owner, err := store.db.Get(orderReplacementTable, []byte(order.Replaces))
	require.NoError(t, err)
	stale := *order
	stale.Status = acme.StatusProcessing
	order.Status = acme.StatusInvalid
	order.Error = acme.NewError(acme.ErrorOrderNotReadyType, "request rejected")
	require.NoError(t, store.UpdateOrder(ctx, order))
	// Retain the prior claim to represent an incomplete release in real storage.
	require.NoError(t, store.db.Set(orderReplacementTable, []byte(order.Replaces), owner))
	source := store.ReleaseOrderReplacement(ctx, order.ID)
	require.Error(t, source)
	err = stale.UpdateStatus(ctx, store)
	require.ErrorContains(t, err, source.Error())
	require.Equal(t, acme.StatusInvalid, stale.Status)
	actual, err := store.db.Get(orderReplacementTable, []byte(order.Replaces))
	require.NoError(t, err)
	require.Equal(t, owner, actual)
}
