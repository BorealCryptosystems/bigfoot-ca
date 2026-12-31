// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build nosqlmemory

package truststate

import (
	"context"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestContinuityDurableScope(t *testing.T) {
	db, err := nosql.New("memory", "")
	require.NoError(t, err)
	defer db.Close()
	require.Equal(t, database.EphemeralTransactions, database.ScopeOf(db))
	require.False(t, durableGeneration(db))
	require.False(t, durableGeneration(nil))
	pair := openGenerationTestPair(t, "bbolt")
	opaque := &unclockedGenerationDatabase{generationDatabase: pair.configuration.db}
	require.Equal(t, database.UnavailableTransactions, database.ScopeOf(opaque))
	d, _, _, _ := generationEvidenceFixture(t)
	for name, rejected := range map[string]database.DB{"memory": db, "unknown": opaque} {
		t.Run(name, func(t *testing.T) {
			for _, open := range []func(context.Context, database.DB, database.DB, TrustInstancePin, int) (*GenerationStore, error){OpenGenerationForUse, OpenGenerationForUpdate, OpenGenerationForInspection} {
				for _, handles := range [][2]database.DB{{rejected, pair.anchor.db}, {pair.configuration.db, rejected}} {
					store, err := open(t.Context(), handles[0], handles[1], d.Instance, 1<<20)
					require.ErrorIs(t, err, ErrState)
					require.Nil(t, store)
				}
			}
		})
	}
}
