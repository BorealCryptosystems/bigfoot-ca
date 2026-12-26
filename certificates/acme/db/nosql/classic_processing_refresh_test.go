// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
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
