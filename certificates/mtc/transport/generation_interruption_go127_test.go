// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

type retrievalDatabase interface {
	database.DB
	database.ContextBoundedReader
	database.ContextPager
	database.ContextUpdater
	database.ContextClockedUpdater
	GetBounded([]byte, []byte, int) ([]byte, error)
	ListPage([]byte, []byte, int, int) ([]*database.Entry, error)
}

// Observe only a successful return from the underlying NoSQL transaction.
// Reads, transaction contents and the driver's result never change.
type retrievalCommitObserver struct {
	retrievalDatabase
	committed func()
}

func (db *retrievalCommitObserver) NoSQLDB() database.DB { return db.retrievalDatabase }
func (db *retrievalCommitObserver) TransactionScope() database.TransactionScope {
	return database.ScopeOf(db.retrievalDatabase)
}

func (db *retrievalCommitObserver) UpdateContext(ctx context.Context, tx *database.Tx) error {
	err := db.retrievalDatabase.UpdateContext(ctx, tx)
	if err == nil {
		db.committed()
	}
	return err
}

func (db *retrievalCommitObserver) UpdateWithClockContext(ctx context.Context, tx *database.Tx) error {
	err := db.retrievalDatabase.UpdateWithClockContext(ctx, tx)
	if err == nil {
		db.committed()
	}
	return err
}

// Each phase has its own handles. A successful read after reopening must
// come from a durable pair, not the canceled client's in-memory view.
func withRetrievalStores(t *testing.T, driver, dir string, run func(config, anchor retrievalDatabase)) {
	t.Helper()
	open := func(role string) database.DB {
		db, err := nosql.New(driver, filepath.Join(dir, role))
		require.NoError(t, err)
		return db
	}
	config := open("configuration")
	defer func() { require.NoError(t, config.Close()) }()
	anchor := open("anchor")
	defer func() { require.NoError(t, anchor.Close()) }()
	run(config.(retrievalDatabase), anchor.(retrievalDatabase))
}

func checkRetrievalCommit(t *testing.T, document truststate.TrustGenerationV1, der []byte, first, second *atomic.Int32) {
	t.Helper()
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			var anchored truststate.GenerationHeadsV1
			for _, stop := range []string{"anchor", "configuration"} {
				dir := t.TempDir()
				one, two := first.Load(), second.Load()
				withRetrievalStores(t, driver, dir, func(config, anchor retrievalDatabase) {
					cancelRetrievalAtCommit(t, document, der, config, anchor, stop)
				})
				require.Equal(t, one+1, first.Load(), stop)
				require.Equal(t, two, second.Load(), "local interruption must not contact a second endpoint")
				withRetrievalStores(t, driver, dir, func(config, anchor retrievalDatabase) {
					// The administrative view can export the dominant anchor.
					// An ordinary reader still requires a coherent pair.
					admin, err := truststate.OpenGenerationForUpdate(t.Context(), config, anchor, document.Instance, 1<<20)
					require.NoError(t, err)
					heads, err := admin.ExportGenerationHeads(t.Context())
					require.NoError(t, err)
					require.Len(t, heads.Heads, 1)
					require.Equal(t, uint16(1), heads.Heads[0].Log)
					require.Positive(t, heads.Heads[0].Size)
					usable, err := truststate.OpenGenerationForUse(t.Context(), config, anchor, document.Instance, 1<<20)
					if stop == "anchor" {
						require.ErrorIs(t, err, truststate.ErrGenerationIncomplete)
						require.ErrorIs(t, err, truststate.ErrGenerationHeadMismatch)
						require.Nil(t, usable)
						anchored = heads
						return
					}
					require.NoError(t, err)
					require.Equal(t, anchored, heads)
					coherent, err := usable.ExportGenerationHeads(t.Context())
					require.NoError(t, err)
					require.Equal(t, heads, coherent)
				})
			}
		})
	}
}

func cancelRetrievalAtCommit(t *testing.T, document truststate.TrustGenerationV1, der []byte, config, anchor retrievalDatabase, stop string) {
	t.Helper()
	const maxBytes = 1 << 20
	initial, err := truststate.OpenGenerationForUpdate(t.Context(), config, anchor, document.Instance, maxBytes)
	require.NoError(t, err)
	wire, err := truststate.EncodeTrustGenerationV1(document, time.Now(), maxBytes)
	require.NoError(t, err)
	approval := truststate.TrustTransitionApproval{PolicyVersion: document.PolicyVersion, Digest: sha256.Sum256(wire), Validation: document.Validation}
	prepared, err := initial.PrepareLocalGeneration(t.Context(), wire, approval, nil, time.Now())
	require.NoError(t, err)
	_, err = initial.ApplyGeneration(t.Context(), prepared, time.Now())
	require.NoError(t, err)
	before, err := initial.ExportGenerationHeads(t.Context())
	require.NoError(t, err)
	require.Empty(t, before.Heads)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var commits []string
	observe := func(db retrievalDatabase, role string) *retrievalCommitObserver {
		return &retrievalCommitObserver{retrievalDatabase: db, committed: func() {
			commits = append(commits, role)
			if role == stop {
				cancel()
			}
		}}
	}
	state, err := truststate.OpenGenerationForUse(ctx, observe(config, "configuration"), observe(anchor, "anchor"), document.Instance, maxBytes)
	require.NoError(t, err)
	client := transport.GenerationLDPClient{State: state, LogNumber: 1, MaxPolicyBytes: maxBytes}
	result, err := client.Retrieve(ctx, der, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, result)
	if stop == "anchor" {
		require.Equal(t, []string{"anchor"}, commits)
		require.ErrorIs(t, err, truststate.ErrGenerationIncomplete)
		require.NotErrorIs(t, err, truststate.ErrHeadAdvanced)
	} else {
		require.Equal(t, []string{"anchor", "configuration"}, commits)
		require.ErrorIs(t, err, truststate.ErrHeadAdvanced)
		require.ErrorIs(t, err, truststate.ErrGenerationObservationFailed)
		require.NotErrorIs(t, err, truststate.ErrGenerationIncomplete)
	}
}

// Measure the last native acceptance on a successful acquisition. Recreate
// the same empty-reader bootstrap on a separate pair, and cancel immediately
// before that acceptance. Each call uses the actual NoSQL transaction.
type leafAcceptanceDB struct {
	*retrievalCommitObserver
	cancel      context.CancelFunc
	interruptAt int
	clocks      int
}

func (db *leafAcceptanceDB) UpdateWithClockContext(ctx context.Context, tx *database.Tx) error {
	db.clocks++
	if db.clocks == db.interruptAt {
		db.cancel()
	}
	return db.retrievalCommitObserver.UpdateWithClockContext(ctx, tx)
}

func checkLeafAcceptanceFailure(t *testing.T, doc truststate.TrustGenerationV1, wire, der []byte, served, contacts *atomic.Int32) {
	t.Helper()
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			first, second := served.Load(), contacts.Load()
			var finalClock int
			var expected truststate.GenerationHeadsV1
			withRetrievalStores(t, driver, t.TempDir(), func(config, anchor retrievalDatabase) {
				finalClock, expected = observeLeafAcceptance(t, doc, wire, der, config, anchor, 0)
				require.Positive(t, finalClock)
			})
			withRetrievalStores(t, driver, t.TempDir(), func(config, anchor retrievalDatabase) {
				observed, heads := observeLeafAcceptance(t, doc, wire, der, config, anchor, finalClock)
				require.Equal(t, finalClock, observed)
				require.Equal(t, expected, heads)
			})
			require.Equal(t, first+2, served.Load())
			require.Equal(t, second, contacts.Load())
		})
	}
}

func observeLeafAcceptance(t *testing.T, doc truststate.TrustGenerationV1, wire, der []byte, config, anchor retrievalDatabase, interruptAt int) (int, truststate.GenerationHeadsV1) {
	t.Helper()
	const max = 1 << 20
	store, err := truststate.OpenGenerationForUpdate(t.Context(), config, anchor, doc.Instance, max)
	require.NoError(t, err)
	prep, err := store.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{PolicyVersion: doc.PolicyVersion, Digest: sha256.Sum256(wire), Validation: doc.Validation}, nil, time.Now())
	require.NoError(t, err)
	_, err = store.ApplyGeneration(t.Context(), prep, time.Now())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	commits := 0
	db := &leafAcceptanceDB{
		retrievalCommitObserver: &retrievalCommitObserver{retrievalDatabase: anchor, committed: func() { commits++ }},
		cancel:                  cancel,
		interruptAt:             interruptAt,
	}
	use, err := truststate.OpenGenerationForUse(ctx, config, db, doc.Instance, max)
	require.NoError(t, err)
	client := transport.GenerationLDPClient{State: use, LogNumber: 1, MaxPolicyBytes: max}
	result, err := client.Retrieve(ctx, der, nil)
	if interruptAt == 0 {
		require.NoError(t, err)
		require.NotNil(t, result.Certificate)
		require.NotNil(t, result.Subtrees)
		require.Equal(t, db.clocks, commits)
	} else {
		require.Zero(t, result)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, truststate.ErrHeadAdvanced)
		require.NotErrorIs(t, err, truststate.ErrGenerationObservationFailed)
		require.NotErrorIs(t, err, truststate.ErrGenerationIncomplete)
		require.Equal(t, interruptAt-1, commits)
	}

	heads, err := store.ExportGenerationHeads(t.Context())
	require.NoError(t, err)
	require.Len(t, heads.Heads, 1)
	require.Positive(t, heads.Heads[0].Size)
	return db.clocks, heads
}
