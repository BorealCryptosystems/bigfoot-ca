// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27 && !nomysql && !nopgx

package truststate

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

func TestGenerationSharedReadBetweenCommits(t *testing.T) {
	testutil.ConfigureSQLTLS(t)
	for _, engine := range []struct{ name, prefix string }{{"postgresql", "BIGFOOT_GENERATION_PG_"}, {"mysql", "BIGFOOT_GENERATION_MY_"}} {
		t.Run(engine.name, func(t *testing.T) {
			exerciseGenerationReadBoundaries(t, openSharedGenerationDiagnosticPair(t, engine.name, engine.prefix))
			t.Run("deadline-read", func(t *testing.T) {
				checkSharedReadDeadline(t, engine.name, os.Getenv(engine.prefix+"ANCHOR_ADMIN"))
			})
		})
	}
}

// A single occupied connection forces expiry inside each actual NoSQL read
// irrespective of the network latency. The holder and both reads have
// independent deadlines. Neither read uses the holder's transaction.
func checkSharedReadDeadline(t *testing.T, engine, dsn string) {
	t.Helper()
	if err := testutil.CheckFixtureDatabase(t.Context(), engine, dsn, "mtc_anchor"); err != nil {
		t.Fatal("unexpected isolated database")
	}
	owner, err := nosql.New(engine, dsn, database.WithMaxOpenConns(1))
	if err != nil {
		t.Fatal("fixture open unavailable")
	}
	defer func() { require.NoError(t, owner.Close()) }()
	db := owner.(generationDatabase)
	key := generationKeys[generationIdentityField]
	const bound = 1 << 20
	expected, err := db.GetBoundedContext(t.Context(), generationTable, key, bound)
	require.NoError(t, err)
	require.NotEmpty(t, expected)
	var point []byte
	var page []*database.Entry
	var pointErr, pageErr error
	limits := database.TransactionLimits{MaxKeyBytes: 64, MaxValueBytes: bound}
	err = owner.(database.AtomicStore).View(t.Context(), limits, func(tx database.ReadTransaction) error {
		if _, err := tx.Get(generationTable, key); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		point, pointErr = db.GetBoundedContext(ctx, generationTable, key, bound)
		cancel()
		ctx, cancel = context.WithTimeout(t.Context(), 50*time.Millisecond)
		page, pageErr = db.ListPageContext(ctx, generationTable, nil, 1, bound)
		cancel()
		return nil
	})
	require.NoError(t, err)
	require.ErrorIs(t, pointErr, context.DeadlineExceeded)
	require.ErrorIs(t, pageErr, context.DeadlineExceeded)
	require.Nil(t, point)
	require.Nil(t, page)
	point, err = db.GetBoundedContext(t.Context(), generationTable, key, bound)
	require.NoError(t, err)
	require.Equal(t, expected, point)
	page, err = db.ListPageContext(t.Context(), generationTable, nil, 1, bound)
	require.NoError(t, err)
	require.Len(t, page, 1)
}
