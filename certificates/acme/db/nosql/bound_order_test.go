// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql"
)

func orderAssignment() registry.Assignment {
	return registry.Assignment{
		Authority: uuid.New(), Epoch: 1,
		Revision: registry.Revision{Number: 2, Candidate: sha256.Sum256([]byte("candidate"))},
		Path: registry.Path{
			Generation: uuid.New(), Version: sha256.Sum256([]byte("issuer")),
			Chain: sha256.Sum256([]byte("chain")),
		},
		Policy: sha256.Sum256([]byte("policy")),
	}
}

func TestBoundOrderPersistence(t *testing.T) {
	for _, kind := range []string{"plain", "ari", "pop", "pop-ari"} {
		t.Run(kind, func(t *testing.T) {
			store := newEABAccountTestDB(t)
			ctx := t.Context()
			account := newBoundAccountTestAccount(t, "provisioner")
			require.NoError(t, store.CreateAccount(ctx, account))
			expected := orderAssignment()
			order, authorizations := newReplacementTestOrder(account)
			var verifier [sha256.Size]byte
			if kind == "pop" || kind == "pop-ari" {
				require.NoError(t, store.ConfigurePoP(1, 1, 32<<10))
				require.NoError(t, store.ReconcilePoP(ctx, time.Now()))
				order, authorizations, verifier = prepareK04MaintenanceOrder(t, account.ID, time.Now().Add(time.Hour))
				order.PoP.AccountKeyID = poPKeyID(t, account.Key)
			}
			order.Assignment = &expected
			order.InitialPolicyJSON = orderPolicyFixture(t)
			switch kind {
			case "plain":
				order.Replaces = ""
				require.NoError(t, store.CreateBoundOrder(ctx, order, authorizations))
			case "ari":
				require.NoError(t, store.CreateOrderReplacing(ctx, order, authorizations, order.Replaces))
			case "pop":
				require.NoError(t, store.CreatePoPOrder(ctx, order, authorizations, verifier))
			case "pop-ari":
				order.Replaces = "AQ.AQ"
				require.NoError(t, store.CreatePoPOrderReplacing(ctx, order, authorizations, verifier, order.Replaces))
			}
			loaded, err := store.GetOrder(ctx, order.ID)
			require.NoError(t, err)
			require.Equal(t, &expected, loaded.Assignment)
			require.Equal(t, order.InitialPolicyJSON, loaded.InitialPolicyJSON)
			require.Error(t, loaded.CheckSingleIssuerFinalization(nil))
			require.Equal(t, order.Replaces, loaded.Replaces)
			wire, err := json.Marshal(loaded)
			require.NoError(t, err)
			require.NotContains(t, string(wire), expected.Path.Generation.String())
			require.NotContains(t, string(wire), "minDurationNanos")
			for _, az := range authorizations {
				persisted, err := store.GetAuthorization(ctx, az.ID)
				require.NoError(t, err)
				require.Equal(t, account.ID, persisted.AccountID)
			}
			loaded.Assignment.Path.Generation = uuid.New()
			loaded.Status = acme.StatusInvalid
			require.Error(t, store.UpdateOrder(ctx, loaded))
			loaded.Assignment = nil
			require.Error(t, store.UpdateOrder(ctx, loaded))
			again, err := store.GetOrder(ctx, order.ID)
			require.NoError(t, err)
			require.Equal(t, &expected, again.Assignment)
			require.Equal(t, acme.StatusPending, again.Status)
			if kind == "plain" || kind == "ari" {
				again.Status = acme.StatusInvalid
				require.NoError(t, store.UpdateOrder(ctx, again))
				terminal, err := store.GetOrder(ctx, order.ID)
				require.NoError(t, err)
				require.Equal(t, &expected, terminal.Assignment)
			}
		})
	}
}

func TestBoundOrderRollback(t *testing.T) {
	store := newEABAccountTestDB(t)
	ctx := t.Context()
	account := newBoundAccountTestAccount(t, "provisioner")
	require.NoError(t, store.CreateAccount(ctx, account))
	order, authorizations := newReplacementTestOrder(account)
	order.Replaces = ""
	require.Error(t, store.CreateBoundOrder(ctx, order, authorizations))
	assignment := orderAssignment()
	assignment.Revision.Candidate = registry.Digest{}
	order.Assignment = &assignment
	order.InitialPolicyJSON = orderPolicyFixture(t)
	require.Error(t, store.CreateBoundOrder(ctx, order, authorizations))
	require.Empty(t, order.ID)
	assignment = orderAssignment()
	require.Error(t, store.CreateOrder(ctx, order))
	require.Empty(t, order.ID)
	order.ProvisionerID = "foreign"
	require.Error(t, store.CreateBoundOrder(ctx, order, authorizations))
	require.NotEmpty(t, order.ID)
	for table, id := range map[string]string{
		string(orderCoreV3Table): order.ID,
		string(authzTable):       authorizations[0].ID,
		string(challengeTable):   authorizations[0].Challenges[0].ID,
	} {
		_, err := store.db.Get([]byte(table), []byte(id))
		require.True(t, nosql.IsErrNotFound(err))
	}
}

func TestBoundOrderCoreIntegrity(t *testing.T) {
	store := newEABAccountTestDB(t)
	ctx := t.Context()
	account := newBoundAccountTestAccount(t, "provisioner")
	require.NoError(t, store.CreateAccount(ctx, account))
	order, az := newReplacementTestOrder(account)
	assignment := orderAssignment()
	order.Replaces = ""
	order.Assignment = &assignment
	order.InitialPolicyJSON = orderPolicyFixture(t)
	require.NoError(t, store.CreateBoundOrder(ctx, order, az))
	id := []byte(order.ID)
	core, err := store.db.Get(orderCoreV3Table, id)
	require.NoError(t, err)
	var record orderCoreV3
	require.NoError(t, json.Unmarshal(core, &record))
	require.Equal(t, &assignment, record.Assignment)
	record.Assignment.Path.Generation = uuid.New()
	moved, err := json.Marshal(record)
	require.NoError(t, err)
	require.NoError(t, store.db.Set(orderCoreV3Table, id, moved))
	_, err = store.GetOrder(ctx, order.ID)
	require.Error(t, err)
	// A structurally incomplete assignment is invalid even with a state
	// digest that matches the edited bytes.
	record.Assignment.Policy = registry.Digest{}
	altered, err := json.Marshal(record)
	require.NoError(t, err)
	state, err := store.db.Get(orderStateV3Table, id)
	require.NoError(t, err)
	var decoded orderStateV3
	require.NoError(t, json.Unmarshal(state, &decoded))
	decoded.CoreHash = sha256.Sum256(altered)
	require.False(t, validOrderV3State(record, decoded))
}

func TestBoundOrderAccountRotation(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		store := newEABAccountTestDB(t)
		ctx := t.Context()
		owner := newBoundAccountTestAccount(t, "provisioner")
		foreign := newBoundAccountTestAccount(t, "provisioner")
		next := newBoundAccountTestAccount(t, "provisioner")
		require.NoError(t, store.CreateAccount(ctx, owner))
		require.NoError(t, store.CreateAccount(ctx, foreign))
		assignment := orderAssignment()
		order, authzs := newReplacementTestOrder(owner)
		order.Assignment = &assignment
		order.InitialPolicyJSON = orderPolicyFixture(t)
		if replacement {
			require.NoError(t, store.CreateOrderReplacing(ctx, order, authzs, order.Replaces))
		} else {
			order.Replaces = ""
			require.NoError(t, store.CreateBoundOrder(ctx, order, authzs))
		}
		before, err := store.GetOrder(ctx, order.ID)
		require.NoError(t, err)
		require.Error(t, store.UpdateAccountKey(ctx, owner.ID, foreign.Key, next.Key))
		require.NoError(t, store.UpdateAccountKey(ctx, owner.ID, owner.Key, next.Key))
		require.Error(t, store.UpdateAccountKey(ctx, owner.ID, owner.Key, foreign.Key))
		keyID, err := acme.KeyToID(next.Key)
		require.NoError(t, err)
		account, err := store.GetAccountByKeyID(ctx, keyID)
		require.NoError(t, err)
		after, err := store.GetOrder(ctx, order.ID)
		require.NoError(t, err)
		require.Equal(t, owner.ID, account.ID)
		require.Equal(t, owner.ID, after.AccountID)
		require.Equal(t, before, after)
		require.Empty(t, after.CertificateID)
		require.Equal(t, &assignment, after.Assignment)
	}
}

func orderPolicyFixture(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(provisioner.ACMEOrderPolicy{
		Version: 1, MinDuration: time.Minute, MaxDuration: 24 * time.Hour,
	})
	require.NoError(t, err)
	_, err = provisioner.ParseACMEOrderPolicy(raw)
	require.NoError(t, err)
	return raw
}

func TestBoundOrderPolicyImmutability(t *testing.T) {
	store := newEABAccountTestDB(t)
	ctx := t.Context()
	account := newBoundAccountTestAccount(t, "provisioner")
	require.NoError(t, store.CreateAccount(ctx, account))
	order, authzs := newReplacementTestOrder(account)
	assignment := orderAssignment()
	order.Assignment = &assignment
	order.Replaces = ""
	require.Error(t, store.CreateBoundOrder(ctx, order, authzs))
	// Failed insertion may allocate unpublished IDs. Use a fresh request.
	order, authzs = newReplacementTestOrder(account)
	order.Assignment = &assignment
	order.Replaces = ""
	order.InitialPolicyJSON = orderPolicyFixture(t)
	require.NoError(t, store.CreateBoundOrder(ctx, order, authzs))
	stored, err := store.GetOrder(ctx, order.ID)
	require.NoError(t, err)
	stored.InitialPolicyJSON = nil
	stored.Status = acme.StatusInvalid
	require.Error(t, store.UpdateOrder(ctx, stored))
	again, err := store.GetOrder(ctx, order.ID)
	require.NoError(t, err)
	require.Equal(t, order.InitialPolicyJSON, again.InitialPolicyJSON)
	require.Equal(t, acme.StatusPending, again.Status)
}
