// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func TestNoSQLFamilyLocalPublicRecord(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			ctx := t.Context()
			j := x.append(t, 1)
			note := x.publish(t, 1, j)
			require.NoError(t, x.family.CheckJournal(ctx, j))
			otherFamily := newRotationFixture(t, driver)
			require.Error(t, otherFamily.family.CheckJournal(ctx, j), "a foreign owner must not borrow publication")
			require.Error(t, x.family.CheckJournal(ctx, nil))
			initial, token, err := j.LocalPublicRecord(ctx)
			require.NoError(t, err)
			require.Nil(t, token)
			require.Zero(t, initial.CheckedSize)
			require.Equal(t, merkle.EmptyHash(), initial.CheckedRoot)
			root, err := j.RootAt(1)
			require.NoError(t, err)
			next := ledger.LocalPublicRecord{CheckedSize: 1,
				CheckedRoot: root,
				Note:        note}
			require.NoError(t, j.StoreLocalPublicRecord(ctx, token, next))
			stored, token, err := j.LocalPublicRecord(ctx)
			require.NoError(t, err)
			require.Equal(t, next, stored)
			require.NotEmpty(t, token)
			require.ErrorIs(t, j.StoreLocalPublicRecord(ctx, nil, next), ledger.ErrConflict)
			require.ErrorIs(t, j.StoreLocalPublicRecord(ctx, token, initial), ledger.ErrConflict)
			bad := next
			bad.CheckedRoot[0] ^= 1
			require.Error(t, j.StoreLocalPublicRecord(ctx, token, bad))
			bad = next
			bad.CheckedSize = 2
			require.Error(t, j.StoreLocalPublicRecord(ctx, token, bad))
			bad = next
			bad.Note = bytes.Repeat([]byte{1}, ledger.MaxLocalPublicNoteBytes+1)
			require.Error(t, j.StoreLocalPublicRecord(ctx, token, bad))
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			require.ErrorIs(t, j.StoreLocalPublicRecord(canceled, token, next), context.Canceled)
			_, _, err = j.LocalPublicRecord(canceled)
			require.ErrorIs(t, err, context.Canceled)
			require.Error(t, j.AdvanceFamilyPublicPromotion(ctx, 0), "current log cannot advance the closed cursor")
			require.Equal(t, uint16(2), x.rotate(t, 1))
			require.NoError(t, j.AdvanceFamilyPublicPromotion(ctx, 0))
			through, err := x.family.PublicPromotionThrough(ctx)
			require.NoError(t, err)
			require.Equal(t, uint16(1), through)
			require.Error(t, j.AdvanceFamilyPublicPromotion(ctx, 0), "stale cursor must fail")
			require.Error(t, j.AdvanceFamilyPublicPromotion(ctx, 1), "cursor must not skip")
			x.reopen(t)
			j, err = x.family.Journal(ctx, 1, 65535, 65535)
			require.NoError(t, err)
			restored, restoredToken, err := j.LocalPublicRecord(ctx)
			require.NoError(t, err)
			require.Equal(t, next, restored)
			require.Equal(t, token, restoredToken)
			through, err = x.family.PublicPromotionThrough(ctx)
			require.NoError(t, err)
			require.Equal(t, uint16(1), through)
			other, err := x.family.Journal(ctx, 2, 65535, 65535)
			require.NoError(t, err)
			otherRecord, otherToken, err := other.LocalPublicRecord(ctx)
			require.NoError(t, err)
			require.Zero(t, otherRecord.CheckedSize)
			require.Empty(t, otherRecord.Note)
			require.Nil(t, otherToken)
			stored.Note[0] ^= 1
			token[0] ^= 1
			again, _, err := j.LocalPublicRecord(ctx)
			require.NoError(t, err)
			require.Equal(t, next, again, "returned buffers must not mutate durable records")
		})
	}
}

func TestNoSQLLocalPublicRecordUnavailable(t *testing.T) {
	for _, j := range []*ledger.NoSQLJournal{nil, new(ledger.NoSQLJournal)} {
		_, _, err := j.LocalPublicRecord(t.Context())
		require.Error(t, err)
		require.Error(t, j.StoreLocalPublicRecord(t.Context(), nil,
			ledger.LocalPublicRecord{CheckedRoot: merkle.EmptyHash()}))
		require.Error(t, j.AdvanceFamilyPublicPromotion(t.Context(), 0))
	}
}
