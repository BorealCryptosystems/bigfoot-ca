// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/stretchr/testify/require"
)

func familyACMEStore(t *testing.T, x *rotationFixture) (*acmedb.DB, *acme.Account) {
	t.Helper()
	store, err := acmedb.New(x.owner)
	require.NoError(t, err)
	roleTable := []byte("test_acme_family_role")
	require.NoError(t, x.owner.CreateTable(roleTable))
	require.NoError(t, store.InitializeEmptyOrdersV3(t.Context(), acmedb.OrderV3Limits{},
		roleTable, []byte("role"), []byte("authority")))
	require.NoError(t, store.BindMTCFamily(t.Context(), x.family))
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	account := &acme.Account{
		Key: &jose.JSONWebKey{Key: public}, Status: acme.StatusValid,
		ProvisionerID: "family-test",
	}
	require.NoError(t, store.CreateAccount(t.Context(), account))
	return store, account
}

func familyACMEOrder(t *testing.T, store *acmedb.DB, account *acme.Account,
	origin string, request [32]byte,
) *acme.Order {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	auth := &acme.Authorization{
		AccountID: account.ID, Status: acme.StatusValid, ExpiresAt: expires,
		Identifier: acme.Identifier{Type: acme.DNS, Value: "example.test"},
	}
	require.NoError(t, store.CreateAuthorization(t.Context(), auth))
	order := &acme.Order{
		AccountID: account.ID, ProvisionerID: account.ProvisionerID,
		Status: acme.StatusReady, ExpiresAt: expires,
		Identifiers: []acme.Identifier{auth.Identifier}, AuthorizationIDs: []string{auth.ID},
	}
	require.NoError(t, store.CreateOrder(t.Context(), order))
	reserved, err := store.ReserveMTCOrder(t.Context(), order.ID, order.AccountID, order.ProvisionerID,
		acme.MTCOrderBinding{Origin: origin, RequestID: request, CSRHash: [32]byte{5}})
	require.NoError(t, err)
	return reserved
}

func TestMTCFamilyClosedOrderLifecycle(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			store, account := familyACMEStore(t, x)
			origin := "oid/1.3.6.1.4.1.1.2.3.0.1"
			unsubmitted := familyACMEOrder(t, store, account, origin, [32]byte{77})
			submitted := familyACMEOrder(t, store, account, origin, [32]byte{1})
			require.NoError(t, unsubmitted.UpdateStatus(t.Context(), store))
			require.Equal(t, acme.StatusProcessing, unsubmitted.Status)
			x.publish(t, 1, x.append(t, 1))
			x.rotate(t, 1)
			for _, owner := range [][2]string{{"foreign", account.ProvisionerID}, {account.ID, "foreign"}} {
				_, err := store.RefreshMTCFamilyOrder(t.Context(), unsubmitted.ID, owner[0], owner[1])
				require.Error(t, err)
			}
			var wg sync.WaitGroup
			results := make(chan error, 6)
			for range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					copy := *unsubmitted
					results <- copy.UpdateStatus(t.Context(), store)
				}()
			}
			wg.Wait()
			close(results)
			for err := range results {
				require.NoError(t, err)
			}
			require.NoError(t, unsubmitted.UpdateStatus(t.Context(), store))
			require.Equal(t, acme.StatusInvalid, unsubmitted.Status)
			require.Equal(t, origin, unsubmitted.MTC.Origin)
			require.Empty(t, unsubmitted.CertificateID)
			require.Contains(t, unsubmitted.Error.Detail, "create a new order")
			require.NoError(t, submitted.UpdateStatus(t.Context(), store))
			require.Equal(t, acme.StatusProcessing, submitted.Status)
			require.Nil(t, submitted.Error)
			stateTable := []byte("acme_order_state_v3")
			before, err := x.owner.Get(stateTable, []byte(unsubmitted.ID))
			require.NoError(t, err)
			require.NoError(t, unsubmitted.UpdateStatus(t.Context(), store))
			after, err := x.owner.Get(stateTable, []byte(unsubmitted.ID))
			require.NoError(t, err)
			require.Equal(t, before, after, "terminal refresh must not rewrite history")
			x.reopen(t)
			store, err = acmedb.New(x.owner)
			require.NoError(t, err)
			require.NoError(t, store.BindMTCFamily(t.Context(), x.family))
			reopened, err := store.GetOrder(t.Context(), unsubmitted.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusInvalid, reopened.Status)
			require.Equal(t, *unsubmitted.MTC, *reopened.MTC)
			require.Equal(t, unsubmitted.Error.Detail, reopened.Error.Detail)
			current := familyACMEOrder(t, store, account, "oid/1.3.6.1.4.1.1.2.3.0.2", [32]byte{78})
			require.NoError(t, current.UpdateStatus(t.Context(), store))
			require.Equal(t, acme.StatusProcessing, current.Status)
			_, err = store.ReserveMTCOrder(t.Context(), reopened.ID, account.ID, account.ProvisionerID, *current.MTC)
			require.Error(t, err, "a terminal order must not move to the new journal")
			old, err := x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			_, _, _, found, err := old.LookupIssuance(unsubmitted.MTC.RequestID, 65535, 65535)
			require.NoError(t, err)
			require.False(t, found)
			_, _, _, found, err = old.LookupIssuance(submitted.MTC.RequestID, 65535, 65535)
			require.NoError(t, err)
			require.True(t, found)
		})
	}
}

func TestMTCFamilyClosedOrderCommitFailure(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[after], func(t *testing.T) {
			x := newRotationFixture(t, "bbolt")
			store, account := familyACMEStore(t, x)
			order := familyACMEOrder(t, store, account, "oid/1.3.6.1.4.1.1.2.3.0.1", [32]byte{77})
			x.publish(t, 1, x.append(t, 1))
			x.rotate(t, 1)
			probe := &rotationCommitFault{DB: x.owner, after: after}
			family, err := ledger.OpenLocalNoSQLFamily(t.Context(), probe, x.config)
			require.NoError(t, err)
			store, err = acmedb.New(probe)
			require.NoError(t, err)
			require.NoError(t, store.BindMTCFamily(t.Context(), family))
			probe.active = true
			err = order.UpdateStatus(t.Context(), store)
			require.Error(t, err)
			require.Equal(t, 1, probe.calls)
			stored, err := store.GetOrder(t.Context(), order.ID)
			require.NoError(t, err)
			if after {
				require.Equal(t, acme.StatusInvalid, stored.Status)
				require.NoError(t, stored.UpdateStatus(t.Context(), store))
			} else {
				require.Equal(t, acme.StatusProcessing, stored.Status)
			}
			require.Equal(t, 1, probe.calls, "observation must not retry the failed transaction")
		})
	}
}

func TestMTCFamilyClosedReplacementRelease(t *testing.T) {
	x := newRotationFixture(t, "bbolt")
	store, account := familyACMEStore(t, x)
	newReplacement := func() *acme.Order {
		identifier := acme.Identifier{Type: acme.DNS, Value: "example.test"}
		order := &acme.Order{
			AccountID: account.ID, ProvisionerID: account.ProvisionerID,
			Status: acme.StatusPending, Replaces: "AQ.AQ",
			Identifiers: []acme.Identifier{identifier}, ExpiresAt: time.Now().Add(time.Hour),
		}
		authorization := &acme.Authorization{
			AccountID: account.ID, Identifier: identifier,
			Status: acme.StatusPending, ExpiresAt: order.ExpiresAt,
			Challenges: []*acme.Challenge{{
				AccountID: account.ID, Type: acme.DNS01,
				Status: acme.StatusPending, Token: "challenge-token",
			}},
		}
		require.NoError(t, store.CreateOrderReplacing(t.Context(), order,
			[]*acme.Authorization{authorization}, order.Replaces))
		// This storage fixture starts from an authorization accepted by the
		// validator; it does not qualify DNS challenge validation.
		authorization.Status = acme.StatusValid
		require.NoError(t, store.UpdateValidatedAuthorization(t.Context(), authorization))
		require.NoError(t, order.UpdateStatus(t.Context(), store))
		require.Equal(t, acme.StatusReady, order.Status)
		return order
	}
	order := newReplacement()
	reserved, err := store.ReserveMTCOrder(t.Context(), order.ID, account.ID, account.ProvisionerID,
		acme.MTCOrderBinding{
			Origin: "oid/1.3.6.1.4.1.1.2.3.0.1", RequestID: [32]byte{77}, CSRHash: [32]byte{5},
		})
	require.NoError(t, err)
	x.publish(t, 1, x.append(t, 1))
	x.rotate(t, 1)
	require.NoError(t, reserved.UpdateStatus(t.Context(), store))
	require.Equal(t, acme.StatusInvalid, reserved.Status)
	require.NoError(t, store.ReleaseOrderReplacement(t.Context(), reserved.ID))
	next := newReplacement()
	require.NotEqual(t, reserved.ID, next.ID)
	require.Equal(t, reserved.Replaces, next.Replaces)
	require.NoError(t, reserved.UpdateStatus(t.Context(), store), "old terminal order must not release the new reservation")
	index, err := x.owner.Get([]byte("acme_order_replacements"), []byte(next.Replaces))
	require.NoError(t, err)
	require.Equal(t, next.ID, string(index))
}
