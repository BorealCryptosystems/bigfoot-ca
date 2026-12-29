// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNoSQLFamilyJournalBinding(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			first := x.append(t, 1)
			id, err := first.FamilyBinding(t.Context(), x.owner)
			require.NoError(t, err)
			_, err = first.FamilyBinding(t.Context(), x.viewOwner)
			require.Error(t, err, "independent store cannot claim journal ownership")
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = first.FamilyBinding(ctx, x.owner)
			require.ErrorIs(t, err, context.Canceled)
			x.publish(t, 1, first)
			require.Equal(t, uint16(2), x.rotate(t, 1))
			again, err := first.FamilyBinding(t.Context(), x.owner)
			require.NoError(t, err)
			require.Equal(t, id, again, "rotation changed historical membership")
			second, err := x.family.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			next, err := second.FamilyBinding(t.Context(), x.owner)
			require.NoError(t, err)
			require.Equal(t, id, next, "next journal belongs to another family")
			x.reopen(t)
			_, err = first.FamilyBinding(t.Context(), x.owner)
			require.Error(t, err, "closed owner remains bound to reopened handle")
			second, err = x.family.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			next, err = second.FamilyBinding(t.Context(), x.owner)
			require.NoError(t, err)
			require.Equal(t, id, next)
		})
	}
}
