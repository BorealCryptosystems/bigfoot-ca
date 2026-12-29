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
)

func TestGenerationSharedConflictDiagnostics(t *testing.T) {
	testutil.ConfigureSQLTLS(t)
	for _, engine := range []struct{ name, prefix string }{{"postgresql", "BIGFOOT_GENERATION_PG_"}, {"mysql", "BIGFOOT_GENERATION_MY_"}} {
		t.Run(engine.name, func(t *testing.T) {
			pair := generationPair{}
			for i, role := range []string{"STATE", "ANCHOR"} {
				dsn := os.Getenv(engine.prefix + role + "_ADMIN")
				if dsn == "" {
					t.Skip("isolated shared generation databases required")
				}
				name := "mtc_state"
				if i == 1 {
					name = "mtc_anchor"
				}
				if err := testutil.CheckFixtureDatabase(t.Context(), engine.name, dsn, name); err != nil {
					t.Fatal("unexpected isolated database")
				}
				owner, err := nosql.New(engine.name, dsn, database.WithSQLOperationTimeout(300*time.Second))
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
