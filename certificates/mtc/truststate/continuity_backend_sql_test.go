// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27 && !nomysql && !nopgx

package truststate

import (
	"os"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

func sharedCrossReaders(t *testing.T, exercise func(*testing.T, crossFactory)) {
	t.Helper()
	sharedReaderCases(t, false, exercise)
}

func sharedReaderCases(t *testing.T, exerciseReopen bool, exercise func(*testing.T, crossFactory)) {
	t.Helper()
	testutil.ConfigureSQLTLS(t)
	for _, engine := range []struct{ name, prefix string }{{"postgresql", "BIGFOOT_GENERATION_PG_"}, {"mysql", "BIGFOOT_GENERATION_MY_"}} {
		t.Run(engine.name, func(t *testing.T) {
			exercise(t, func(t *testing.T, size uint64) *crossReader {
				t.Helper()
				// The fixture verifies both isolated database names and
				// rejects any existing table before creating the pair. Drop
				// only those test-owned tables before the handles close.
				pair := openSharedGenerationDiagnosticPair(t, engine.name, engine.prefix)
				for _, domain := range []generationDomain{pair.configuration, pair.anchor} {
					t.Cleanup(func() { require.NoError(t, domain.db.DeleteTable(generationTable)) })
				}
				if exerciseReopen {
					return independentSharedReader(t, size, engine.name, engine.prefix)
				}
				return newBackendCrossReader(t, size, pair)
			})
		})
	}
}

// The initial fixture handles own table setup and cleanup only. All reader
// pools close at each restart, with no policy or anchor handle carried over.
func independentSharedReader(t *testing.T, size uint64, engine, prefix string) *crossReader {
	t.Helper()
	r := newCrossFixture(t, size)
	var closeReader []func() error
	closeAll := func() {
		for _, closeDB := range closeReader {
			if err := closeDB(); err != nil {
				t.Error(err)
			}
		}
		closeReader = nil
	}
	t.Cleanup(closeAll)
	r.reconnect = func(t *testing.T) {
		t.Helper()
		closeAll()
		r.store = nil
		open := func(role string) generationDatabase {
			owner, err := nosql.New(engine, os.Getenv(prefix+role+"_ADMIN"), database.WithSQLOperationTimeout(300*time.Second))
			if err != nil {
				t.Fatal("reopen isolated database")
			}
			closeReader = append(closeReader, owner.Close)
			return owner.(generationDatabase)
		}
		store, err := OpenGenerationForUpdate(t.Context(), open("STATE"), open("ANCHOR"), r.doc.Instance, 1<<20)
		require.NoError(t, err)
		r.store = store
	}
	r.reopen(t, true)
	r.install(t)
	return r
}
func TestGenerationSharedContinuityCompetition(t *testing.T) {
	sharedReaderCases(t, true, func(t *testing.T, fresh crossFactory) {
		exerciseContinuityCompetition(t, fresh)
		exerciseSDKConflict(t, fresh)
		t.Run("recovery", func(t *testing.T) { exerciseRecovery(t, fresh(t, 8)) })
		t.Run("capacity", func(t *testing.T) { exerciseViewCapacity(t, fresh(t, 8)) })
	})
}

func TestGenerationSharedApplicationOutcome(t *testing.T) {
	sharedCrossReaders(t, exerciseGenerationApplicationOutcome)
}

func TestGenerationSharedPostCommitObservation(t *testing.T) {
	sharedCrossReaders(t, exerciseGenerationPostCommitObservation)
}
