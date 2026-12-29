// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27 && !nomysql && !nopgx

package truststate

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestGenerationSharedConflictDiagnostics(t *testing.T) {
	testutil.ConfigureSQLTLS(t)
	for _, engine := range []struct{ name, prefix string }{{"postgresql", "BIGFOOT_GENERATION_PG_"}, {"mysql", "BIGFOOT_GENERATION_MY_"}} {
		t.Run(engine.name, func(t *testing.T) {
			pair := openSharedGenerationDiagnosticPair(t, engine.name, engine.prefix)
			exerciseGenerationConflictDiagnostics(t, pair)
			// A separate fresh fixture exercises the signed SDK acquisition after the
			// lower-level diagnostics. Only these isolated test tables are reset.
			for _, domain := range []generationDomain{pair.configuration, pair.anchor} {
				if err := domain.db.DeleteTable(generationTable); err != nil {
					t.Fatal(err)
				}
				if err := domain.db.CreateTable(generationTable); err != nil {
					t.Fatal(err)
				}
				if err := domain.db.(database.ValueCapacity).EnsureValueCapacity(generationTable, (1<<20)+40, true); err != nil {
					t.Fatal(err)
				}
			}
			exerciseGenerationConcurrentAcquisition(t, pair)

		})
	}
}

func openSharedGenerationDiagnosticPair(t *testing.T, engine, prefix string) generationPair {
	t.Helper()
	pair := generationPair{}
	for i, role := range []string{"STATE", "ANCHOR"} {
		dsn := os.Getenv(prefix + role + "_ADMIN")
		if dsn == "" {
			t.Skip("isolated shared generation databases required")
		}
		name := "mtc_state"
		if i == 1 {
			name = "mtc_anchor"
		}
		if err := testutil.CheckFixtureDatabase(t.Context(), engine, dsn, name); err != nil {
			t.Fatal("unexpected isolated database")
		}
		owner, err := nosql.New(engine, dsn, database.WithSQLOperationTimeout(300*time.Second))
		if err != nil {
			t.Fatal("fixture open unavailable")
		}
		t.Cleanup(func() {
			if err := owner.Close(); err != nil {
				t.Error(err)
			}
		})
		if exists, err := nosql.TableExists(owner, generationTable); err != nil || exists {
			t.Fatal("fixture not empty")
		}
		if err := owner.CreateTable(generationTable); err != nil {
			t.Fatal(err)
		}
		if err := owner.(database.ValueCapacity).EnsureValueCapacity(generationTable, (1<<20)+40, true); err != nil {
			t.Fatal(err)
		}
		d := generationDomain{db: owner.(generationDatabase), identity: generationRecordFixture().Identity, role: generationConfiguration, maxPolicy: 1 << 20, limits: generationRecordLimits{MaxHeads: 16, MaxRanges: 16}}
		if i == 0 {
			pair.configuration = d
		} else {
			d.role = generationAnchor
			pair.anchor = d
		}
	}
	return pair
}

func TestGenerationSharedNativeNoWriteRefusal(t *testing.T) {
	testutil.ConfigureSQLTLS(t)
	for _, engine := range []struct{ name, prefix string }{{"postgresql", "BIGFOOT_GENERATION_PG_"}, {"mysql", "BIGFOOT_GENERATION_MY_"}} {
		t.Run(engine.name, func(t *testing.T) {
			pair := openSharedGenerationDiagnosticPair(t, engine.name, engine.prefix)
			before, security, payload := initialGenerationPair(t, pair)
			for _, kind := range []string{"invalid", "unsupported"} {
				t.Run(kind, func(t *testing.T) {
					// The actual SQL handle rejects the amended batch through the
					// nosql context contract, before executing any native statements.
					candidate := pair
					observer := &observedGenerationDatabase{generationDatabase: pair.anchor.db}
					candidate.anchor.db = observer
					want := database.ErrInvalidTransaction
					if kind == "invalid" {
						observer.amendBatch = func(tx *database.Tx) { tx.Operations = append(tx.Operations, nil) }
					} else {
						want = database.ErrOpNotSupported
						observer.amendBatch = func(tx *database.Tx) { tx.CreateTable([]byte("forbidden_schema")) }
					}
					window := generationTimeWindow{start: time.Now().Add(-time.Minute), end: time.Now().Add(time.Minute)}
					err := candidate.publishWithWindow(t.Context(), before, security, payload, &window)
					if !errors.Is(err, want) || errors.Is(err, ErrGenerationIncomplete) {
						t.Fatal("SQL handle input refusal mislabeled", err)
					}
					after, err := pair.capture(t.Context())
					if err != nil || !equalGenerationRaw(after.configuration, before.configuration) || !equalGenerationRaw(after.anchor, before.anchor) {
						t.Fatal("pair changed after SQL input refusal", err)
					}
				})
			}

			native := pair.anchor.db
			pair.anchor.db = &observedGenerationDatabase{generationDatabase: native, beforeUpdate: func() {
				if err := native.Close(); err != nil {
					t.Fatal(err)
				}
			}}
			window := generationTimeWindow{start: time.Now().Add(-time.Minute), end: time.Now().Add(time.Minute)}
			err := pair.publishWithWindow(t.Context(), before, security, payload, &window)
			if !errors.Is(err, database.ErrTransactionNotStarted) || errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("native BEGIN refusal mislabeled", err)
			}
			config, _, err := pair.configuration.capture(t.Context())
			if err != nil || !equalGenerationRaw(config, before.configuration) {
				t.Fatal("configuration changed after BEGIN refusal", err)
			}
		})
	}
}
