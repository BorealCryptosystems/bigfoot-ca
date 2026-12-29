//go:build go1.27 && !nomysql && !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// Two independently named databases are required. All physical access,
// including the isolated fixture's grants, remains behind nosql.
func TestGenerationSharedDomains(t *testing.T) {
	testutil.ConfigureSQLTLS(t)
	for _, engine := range []struct {
		name, prefix, principal string
	}{
		{"postgresql", "BIGFOOT_GENERATION_PG_", "mtc_service"},
		{"mysql", "BIGFOOT_GENERATION_MY_", "mtc_service@%"},
	} {
		t.Run(engine.name, func(t *testing.T) {
			const limit = 1 << 20
			var admin, service [2]database.DB
			var dsns [2]string
			for index, role := range []string{"STATE", "ANCHOR"} {
				dsn := os.Getenv(engine.prefix + role + "_ADMIN")
				dsns[index] = os.Getenv(engine.prefix + role + "_SERVICE")
				if dsn == "" || dsns[index] == "" {
					t.Skip("two isolated generation databases and service credentials required")
				}
				name := "mtc_state"
				if index == 1 {
					name = "mtc_anchor"
				}
				if err := testutil.CheckFixtureDatabase(t.Context(), engine.name, dsn, name); err != nil {
					t.Fatal("unexpected isolated database")
				}
				owner, err := nosql.New(engine.name, dsn, database.WithSQLOperationTimeout(300*time.Second))
				if err != nil {
					t.Fatal("isolated administrative connection unavailable")
				}
				admin[index] = owner
				t.Cleanup(func() {
					if err := owner.Close(); err != nil {
						t.Error(err)
					}
				})
				if exists, err := nosql.TableExists(owner, generationTable); err != nil || exists {
					t.Fatal("generation fixture is not empty")
				}
				if err := testutil.SetFixtureServiceLogin(t.Context(), engine.name, dsn, engine.principal, false); err != nil {
					t.Fatal("cannot exclude fixture service")
				}
				// Table preparation is deliberately separate from application.
				// Keep cleanup independent of the eventual service result.
				t.Cleanup(func() {
					if err := testutil.SetFixtureServiceLogin(context.Background(), engine.name, dsn, engine.principal, false); err != nil {
						t.Error("cannot disable fixture service")
					}
					if exists, err := nosql.TableExists(owner, generationTable); err != nil {
						t.Error(err)
					} else if exists {
						if err := owner.DeleteTable(generationTable); err != nil {
							t.Error(err)
						}
					}
				})
			}
			fixture := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
			payload, approval, evidence := localGenerationInput(t, fixture.document, []GenerationLogEvidence{fixture.evidence}, fixture.now)
			initial, err := OpenGenerationForUpdate(t.Context(), admin[0], admin[1], fixture.document.Instance, limit)
			if err != nil {
				t.Fatal(err)
			}
			prepared, err := initial.PrepareLocalGeneration(t.Context(), payload, approval, evidence, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := initial.ApplyGeneration(t.Context(), prepared, fixture.now); err == nil {
				t.Fatal("application created shared schema")
			}
			for index, owner := range admin {
				if exists, err := nosql.TableExists(owner, generationTable); err != nil || exists {
					t.Fatal("failed application created a table")
				}
				if err := owner.CreateTable(generationTable); err != nil {
					t.Fatal(err)
				}
				capacity := owner.(database.ValueCapacity)
				if engine.name == "mysql" {
					if err := capacity.EnsureValueCapacity(generationTable, limit+40, false); err == nil {
						t.Fatal("default BLOB unexpectedly satisfies generation budget")
					}
				}
				if engine.name == "mysql" && index == 0 {
					// Before either domain is published, even an administrative
					// application refuses insufficient existing column capacity.
					if _, err := initial.ApplyGeneration(t.Context(), prepared, fixture.now); err == nil {
						t.Fatal("application widened an insufficient column")
					}
					if _, err := owner.Get(generationTable, []byte("identity")); !database.IsErrNotFound(err) {
						t.Fatal("capacity refusal wrote a domain")
					}
				}
				if err := capacity.EnsureValueCapacity(generationTable, limit+40, true); err != nil {
					t.Fatal("administrative column preparation", err)
				}
				role, name := "STATE", "mtc_state"
				if index == 1 {
					role, name = "ANCHOR", "mtc_anchor"
				}
				dsn := os.Getenv(engine.prefix + role + "_ADMIN")
				if err := testutil.GrantFixtureServiceData(t.Context(), engine.name, dsn, name, engine.principal); err != nil {
					t.Fatal("cannot grant fixture data access")
				}
			}
			if err := testutil.SetFixtureServiceLogin(t.Context(), engine.name, os.Getenv(engine.prefix+"STATE_ADMIN"), engine.principal, true); err != nil {
				t.Fatal("cannot enable fixture service")
			}
			openService := func(index int) database.DB {
				t.Helper()
				owner, err := nosql.New(engine.name, dsns[index], database.WithSQLSchemaValidationOnly(),
					database.WithSQLOperationTimeout(300*time.Second))
				if err != nil {
					t.Fatal("isolated service connection unavailable")
				}
				return owner
			}
			for index := range service {
				service[index] = openService(index)
			}
			t.Cleanup(func() {
				for _, owner := range service {
					if err := owner.Close(); err != nil {
						t.Error(err)
					}
				}
			})
			for _, owner := range service {
				if err := owner.CreateTable([]byte("forbidden_runtime_table")); err == nil {
					t.Fatal("runtime created a table")
				}
				if exists, err := nosql.TableExists(owner, []byte("forbidden_runtime_table")); err != nil || exists {
					t.Fatal("runtime refusal left a table")
				}
			}
			first, err := OpenGenerationForUpdate(t.Context(), service[0], service[1], fixture.document.Instance, limit)
			if err != nil {
				t.Fatal(err)
			}
			second, err := OpenGenerationForUpdate(t.Context(), service[0], service[1], fixture.document.Instance, limit)
			if err != nil {
				t.Fatal(err)
			}
			one, err := first.PrepareLocalGeneration(t.Context(), payload, approval, evidence, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			two, err := second.PrepareLocalGeneration(t.Context(), payload, approval, evidence, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := first.ApplyGeneration(t.Context(), one, fixture.now); err != nil || result.Application != GenerationInstalled {
				t.Fatal("first installation", err)
			}
			if _, err := second.ApplyGeneration(t.Context(), two, fixture.now); !errors.Is(err, ErrPreparationStale) {
				t.Fatal("second owner ignored real CAS conflict", err)
			}
			// Reopen real driver connections, without initialization or repair.
			for index := range service {
				if err := service[index].Close(); err != nil {
					t.Fatal(err)
				}
				service[index] = openService(index)
			}
			reader, err := OpenGenerationForUse(t.Context(), service[0], service[1], fixture.document.Instance, limit)
			if err != nil {
				t.Fatal("service reopen", err)
			}
			view, err := reader.OpenVerifier(t.Context(), 1, nil, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := view.VerifyStandalone(t.Context(), fixture.standalone, fixture.now); err != nil {
				t.Fatal("real certificate", err)
			}
			if _, _, err := view.VerifyLandmarkRelative(t.Context(), fixture.relative, fixture.now); err != nil {
				t.Fatal("real relative proof", err)
			}
			t.Run("live acceptance clock", func(t *testing.T) {
				captured, err := reader.pair.capture(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				valid := generationTimeWindow{start: now.Add(-time.Minute), end: now.Add(time.Minute)}
				if err := reader.pair.anchor.accept(t.Context(), captured.anchor, valid); err != nil {
					t.Fatal(err)
				}
				expired := generationTimeWindow{start: now.Add(-time.Minute), end: now.Add(-time.Second)}
				if err := reader.pair.anchor.accept(t.Context(), captured.anchor, expired); !errors.Is(err, ErrValidationExpired) {
					t.Fatal("expired guard", err)
				}
				cancelled, cancel := context.WithCancel(t.Context())
				cancel()
				if err := reader.pair.anchor.accept(cancelled, captured.anchor, valid); !errors.Is(err, context.Canceled) {
					t.Fatal("cancelled guard", err)
				}
				after, err := reader.pair.capture(t.Context())
				if err != nil || !equalGenerationRaw(after.anchor, captured.anchor) || !equalGenerationRaw(after.configuration, captured.configuration) {
					t.Fatal("guard altered state", err)
				}
			})
			t.Run("expiry between domain writes", func(t *testing.T) {
				captured, err := reader.pair.capture(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				current, err := captured.current()
				if err != nil {
					t.Fatal(err)
				}
				exerciseGenerationExpiryBetweenWrites(t, reader.pair, captured, current.security, current.policy.Payload, func() func() {
					lock, err := testutil.HoldFixtureRecord(t.Context(), engine.name, os.Getenv(engine.prefix+"STATE_ADMIN"),
						string(generationTable), generationKeys[generationIdentityField], captured.configuration[generationIdentityField])
					if err != nil {
						t.Fatal("cannot hold isolated generation record")
					}
					var released bool
					return func() {
						if !released {
							released = true
							if err := lock.Close(); err != nil {
								t.Error(err)
							}
						}
					}
				})
				// This low-level transaction recipe changes the head only. Restore
				// the fixture's expected continuity input for the remaining cases.
				after, err := reader.ExportGenerationHeads(t.Context())
				if err != nil || len(after.Heads) != 1 {
					t.Fatal("coherent post-expiry head", err)
				}
				fixture.evidence.Size = after.Heads[0].Size
				fixture.evidence.Root = after.Heads[0].Root
			})
			if engine.name == "mysql" {
				lowDSN := os.Getenv(engine.prefix + "STATE_LOW_PACKET")
				if lowDSN == "" {
					t.Fatal("missing bounded packet fixture")
				}
				low, err := nosql.New(engine.name, lowDSN, database.WithSQLSchemaValidationOnly())
				if err != nil {
					t.Fatal("bounded packet fixture unavailable")
				}
				_, admissionErr := OpenGenerationForUse(t.Context(), low, service[1], fixture.document.Instance, limit)
				if closeErr := low.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if admissionErr == nil {
					t.Fatal("runtime ignored insufficient configured transport budget")
				}
			}

			first, err = OpenGenerationForUpdate(t.Context(), service[0], service[1], fixture.document.Instance, limit)
			if err != nil {
				t.Fatal(err)
			}
			next := cloneGenerationDocument(t, fixture.document)
			next.PolicyVersion++
			next.Logs = nil
			nextPayload, nextApproval, _ := localGenerationInput(t, next, nil, fixture.now)
			pending, err := first.PrepareLocalGeneration(t.Context(), nextPayload, nextApproval, nil, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			anchor, err := pending.pair.anchor.encodeComplete(pending.security, pending.payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := pending.pair.anchor.publish(t.Context(), pending.before.anchor, anchor); err != nil {
				t.Fatal(err)
			}
			before, err := first.pair.capture(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenGenerationForUse(t.Context(), service[0], service[1], fixture.document.Instance, limit); !errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("runtime admitted or completed an interrupted pair", err)
			}
			if _, err := OpenGenerationForInspection(t.Context(), service[0], service[1], fixture.document.Instance, limit); !errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("inspection admitted an interrupted pair", err)
			}
			after, err := first.pair.capture(t.Context())
			if err != nil || !equalGenerationRaw(before.configuration, after.configuration) || !equalGenerationRaw(before.anchor, after.anchor) {
				t.Fatal("read changed interrupted records", err)
			}
			completion, err := first.PrepareLocalGeneration(t.Context(), nextPayload, nextApproval, nil, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := first.ApplyGeneration(t.Context(), completion, fixture.now); err != nil || result.Application != GenerationMetadataCompleted {
				t.Fatal("explicit exact completion", err)
			}
			if err := view.Current(t.Context(), fixture.now); !errors.Is(err, ErrGenerationChanged) {
				t.Fatal("old certificate handle survived policy replacement", err)
			}
			heads, err := first.ExportGenerationHeads(t.Context())
			if err != nil || len(heads.Heads) != 1 || heads.Heads[0].Root != fixture.evidence.Root {
				t.Fatal("empty replacement lost historical head", err)
			}
			if _, err := first.PrepareLocalGeneration(t.Context(), payload, approval, evidence, fixture.now); err == nil {
				t.Fatal("old policy reinstated")
			}
		})
	}
}
