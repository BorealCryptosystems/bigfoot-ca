// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

type orderCreationFixture struct {
	adapter *DB
	owner   storage.DB
	account *acme.Account
	initial popContextSnapshot
}

// Hide the optional reader only; keep the real owner's clock available so
// shared-store creation reaches the capability being tested.
type orderCreationNoReader struct {
	storage.DB
}

func (p orderCreationNoReader) ServerNow(ctx context.Context) (time.Time, error) {
	return p.DB.(database.ServerClock).ServerNow(ctx)
}

func (p orderCreationNoReader) GetBounded(table, key []byte, limit int) ([]byte, error) {
	return p.DB.(boundedPointGetter).GetBounded(table, key, limit)
}

func (p orderCreationNoReader) UpdateContext(ctx context.Context, tx *database.Tx) error {
	return p.DB.(database.ContextUpdater).UpdateContext(ctx, tx)
}

func newOrderCreationFixture(t *testing.T, adapter *DB, owner storage.DB) *orderCreationFixture {
	t.Helper()
	original := snapshotPoPContext(t, owner)
	t.Cleanup(func() {
		adapter.db = owner
		original.restore(t, owner)
	})
	require.NoError(t, adapter.SetPoPSQLConflictRetries(2))
	require.NoError(t, adapter.ConfigurePoP(1, 1, 32<<10))
	require.NoError(t, adapter.ReconcilePoP(t.Context(), time.Now()))
	account := newBoundAccountTestAccount(t, "provisioner")
	require.NoError(t, adapter.CreateAccount(t.Context(), account))
	return &orderCreationFixture{
		adapter: adapter,
		owner:   owner,
		account: account,
		initial: snapshotPoPContext(t, owner),
	}
}

type orderCreationCase struct {
	fixture        *orderCreationFixture
	kind           string
	order          *acme.Order
	authorizations []*acme.Authorization
	verifier       [sha256.Size]byte
}

func (f *orderCreationFixture) prepare(t *testing.T, kind string) *orderCreationCase {
	t.Helper()
	f.adapter.db = f.owner
	f.initial.restore(t, f.owner)
	f.adapter.popReady = true
	f.adapter.clearPoPSQLGeneration()
	order, authorizations := newReplacementTestOrder(f.account)
	order.Replaces = ""
	var verifier [sha256.Size]byte
	if kind == "pop" || kind == "pop-replacement" {
		order, authorizations, verifier = prepareK04MaintenanceOrder(t, f.account.ID, time.Now().Add(time.Hour))
		order.PoP.AccountKeyID = poPKeyID(t, f.account.Key)
		order.PoP.AccountKeyGeneration = f.account.KeyGeneration
	}
	if kind == "bound" {
		assignment := orderAssignment()
		order.Assignment = &assignment
		order.InitialPolicyJSON = orderPolicyFixture(t)
	}
	if kind == "replacement" || kind == "pop-replacement" {
		order.Replaces = "AQ.AQ"
	}
	if kind == "classic" {
		authorizations = nil
	}
	return &orderCreationCase{
		fixture:        f,
		kind:           kind,
		order:          order,
		authorizations: authorizations,
		verifier:       verifier,
	}
}

func (c *orderCreationCase) invoke(ctx context.Context) error {
	db := c.fixture.adapter
	switch c.kind {
	case "classic":
		return db.CreateOrder(ctx, c.order)
	case "bound":
		return db.CreateBoundOrder(ctx, c.order, c.authorizations)
	case "replacement":
		return db.CreateOrderReplacing(ctx, c.order, c.authorizations, c.order.Replaces)
	case "pop":
		return db.CreatePoPOrder(ctx, c.order, c.authorizations, c.verifier)
	default:
		return db.CreatePoPOrderReplacing(ctx, c.order, c.authorizations, c.verifier, c.order.Replaces)
	}
}

func assertOrderCreationUnchanged(t *testing.T, before popContextSnapshot, owner storage.DB) {
	t.Helper()
	current := snapshotPoPContext(t, owner)
	for table, entries := range before {
		byKey := make(map[string]*database.Entry, len(current[table]))
		for _, entry := range current[table] {
			if _, duplicate := byKey[string(entry.Key)]; duplicate {
				t.Fatal("duplicate snapshot key")
			}
			byKey[string(entry.Key)] = entry
		}
		if len(entries) != len(byKey) {
			t.Fatalf("refused creation changed table %s", table)
		}
		for _, entry := range entries {
			actual, ok := byKey[string(entry.Key)]
			if !ok || !bytes.Equal(entry.Bucket, actual.Bucket) || !bytes.Equal(entry.Value, actual.Value) {
				t.Fatalf("refused creation changed a row in %s", table)
			}
		}
	}
}

func (c *orderCreationCase) verify(t *testing.T, committed bool) {
	t.Helper()
	f := c.fixture
	if !committed {
		assertOrderCreationUnchanged(t, f.initial, f.owner)
		return
	}
	observer := &DB{
		db:            f.owner,
		popCapacity:   f.adapter.popCapacity,
		popOrderBytes: f.adapter.popOrderBytes,
	}
	order, err := observer.getDBOrder(t.Context(), c.order.ID)
	require.NoError(t, err)
	require.Equal(t, c.order.AccountID, order.AccountID)
	require.Equal(t, c.order.ProvisionerID, order.ProvisionerID)
	require.Equal(t, c.order.Identifiers, order.Identifiers)
	require.Equal(t, c.order.Assignment, order.Assignment)
	require.Equal(t, c.order.InitialPolicyJSON, order.InitialPolicyJSON)
	require.Equal(t, c.order.PoP, order.PoP)
	require.Equal(t, acme.StatusPending, order.Status)
	require.Len(t, order.AuthorizationIDs, len(c.authorizations))
	for i, expected := range c.authorizations {
		require.Equal(t, expected.ID, order.AuthorizationIDs[i])
		authz, err := observer.GetAuthorization(t.Context(), expected.ID)
		require.NoError(t, err)
		require.Equal(t, expected.AccountID, authz.AccountID)
		require.Equal(t, expected.Identifier, authz.Identifier)
		require.Len(t, authz.Challenges, len(expected.Challenges))
		for j, challenge := range authz.Challenges {
			require.Equal(t, expected.Challenges[j].ID, challenge.ID)
			require.Equal(t, expected.Challenges[j].Type, challenge.Type)
			require.Equal(t, expected.Challenges[j].Status, challenge.Status)
		}
	}
	index, err := accountOrderIndexKey(order)
	require.NoError(t, err)
	_, err = f.owner.Get(accountOrderPageV3Table, index)
	require.NoError(t, err)
	if c.order.Replaces != "" {
		value, err := f.owner.Get(orderReplacementTable, []byte(c.order.Replaces))
		require.NoError(t, err)
		require.Equal(t, order.ID, string(value))
	}
	if c.order.PoP != nil {
		index, err := observer.readPoPCapacityIndex()
		require.NoError(t, err)
		require.True(t, index.Members[order.ID].Active)
		slot, err := observer.readPoPSlot(index.Members[order.ID].Slot)
		require.NoError(t, err)
		require.Equal(t, order.ID, slot.OrderID)
		challenge, err := observer.getPoPDBChallenge(t.Context(), slot.ChallengeID)
		require.NoError(t, err)
		require.True(t, bytes.Equal(c.verifier[:], challenge.PoPVerifier), "exact verifier changed")
	}
}
