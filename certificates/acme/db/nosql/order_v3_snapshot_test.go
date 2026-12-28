// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type orderSnapshotTransitionDB struct {
	nosql.DB
	stateReads int
	indexReads int
	transition func() error
}

func (store *orderSnapshotTransitionDB) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	return store.GetBoundedContext(context.Background(), bucket, key, limit)
}

func (store *orderSnapshotTransitionDB) GetBoundedContext(ctx context.Context, bucket, key []byte,
	limit int,
) ([]byte, error) {
	if bytes.Equal(bucket, orderStateV3Table) {
		store.stateReads++
		if store.stateReads == 2 && store.transition != nil {
			transition := store.transition
			store.transition = nil
			if err := transition(); err != nil {
				return nil, err
			}
		}
	}
	if bytes.Equal(bucket, accountOrderPageV3Table) {
		store.indexReads++
	}
	return store.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

func TestOrderV3ReadRetriesOneCommittedTransition(t *testing.T) {
	ctx := context.Background()
	store := newAccountOrderIndexTestDB(t)
	initial := testV3Order(t, store, "transition-order")
	updated, err := dbOrderToACME(initial)
	if err != nil {
		t.Fatal(err)
	}
	updated.Status = acme.StatusInvalid
	intercept := &orderSnapshotTransitionDB{DB: store.db}
	intercept.transition = func() error {
		return store.UpdateOrder(ctx, updated)
	}
	store.db = intercept
	got, err := store.GetOrder(ctx, initial.ID)
	if err != nil || got.Status != acme.StatusInvalid ||
		intercept.transition != nil {
		t.Fatalf("committed order transition was not read consistently: %+v, %v", got, err)
	}
}

func TestOrderV3ReadRejectsPersistentlyCorruptIndex(t *testing.T) {
	store := newAccountOrderIndexTestDB(t)
	order := testV3Order(t, store, "corrupt-index-order")
	key, err := accountOrderIndexKey(order)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.db.Set(accountOrderPageV3Table, key, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	intercept := &orderSnapshotTransitionDB{DB: store.db}
	store.db = intercept
	got, err := store.GetOrder(context.Background(), order.ID)
	if got != nil || err == nil ||
		!strings.Contains(err.Error(), "index differs from state") ||
		intercept.indexReads != maxOrderV3SnapshotAttempts {
		t.Fatalf("corrupt index accepted or read without bound: %+v, %v, attempts=%d",
			got, err, intercept.indexReads)
	}
}
