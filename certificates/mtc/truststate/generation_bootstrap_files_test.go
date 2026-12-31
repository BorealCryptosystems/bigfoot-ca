// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestGenerationBootstrapFreshFilesAndCompletion(t *testing.T) {
	document, now := generationDocumentFixture(t)
	payload, approval, _ := localGenerationInput(t, document, nil, now)
	configPath := filepath.Join(t.TempDir(), "configuration.db")
	anchorPath := filepath.Join(t.TempDir(), "anchor.db")
	files, err := OpenGenerationFilesForBootstrap(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if present, err := nosql.TableExists(files.configuration, generationTable); err != nil || present {
		t.Fatal("opening created schema", err)
	}
	bad := approval
	bad.Digest[0] ^= 1
	if _, err := files.PrepareLocalGeneration(t.Context(), payload, bad, nil, now); err == nil {
		t.Fatal("unapproved policy")
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{configPath, anchorPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unused new file not cleaned", err)
		}
	}
	files, err = OpenGenerationFilesForBootstrap(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := files.PrepareLocalGeneration(t.Context(), payload, approval, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.ApplyGeneration(t.Context(), prepared, now); err != nil {
		t.Fatal("atomic schema and records", err)
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenGenerationFilesForInspection(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	// Losing the configuration file does not authorize replacing the anchor.
	// Explicit completion uses its exact already validated version and digest.
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	files, err = OpenGenerationFilesForBootstrap(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.ReadGeneration(t.Context(), now); !errors.Is(err, ErrGenerationIncomplete) {
		t.Fatal("missing configuration admitted", err)
	}
	prepared, err = files.PrepareLocalGeneration(t.Context(), payload, approval, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	result, err := files.ApplyGeneration(t.Context(), prepared, now)
	if err != nil || result.Application != GenerationMetadataCompleted {
		t.Fatal("exact completion", err)
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err = OpenGenerationFilesForInspection(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	current, err := reader.ReadGeneration(t.Context(), now)
	if err != nil || current.Version != approval.PolicyVersion || current.Digest != approval.Digest {
		t.Fatal("completion changed the anchored policy", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGenerationBootstrapRefusesHistoricalAndMissingAnchor(t *testing.T) {
	document, _ := generationDocumentFixture(t)
	legacyConfig := filepath.Join(t.TempDir(), "legacy-config.db")
	legacyAnchor := filepath.Join(t.TempDir(), "legacy-anchor.db")
	legacy, err := Open(legacyConfig, legacyAnchor, "historical-instance", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	configHash, anchorHash := generationFileHash(t, legacyConfig), generationFileHash(t, legacyAnchor)
	missingConfig := filepath.Join(t.TempDir(), "new-config.db")
	missingAnchor := filepath.Join(t.TempDir(), "new-anchor.db")
	for _, paths := range [][2]string{{missingConfig, legacyAnchor}, {legacyConfig, missingAnchor}, {legacyConfig, legacyAnchor}} {
		if _, err := OpenGenerationFilesForBootstrap(t.Context(), paths[0], paths[1], document.Instance, 1<<20, time.Second); err == nil {
			t.Fatal("historical or absent anchor adopted")
		}
	}
	if generationFileHash(t, legacyConfig) != configHash || generationFileHash(t, legacyAnchor) != anchorHash {
		t.Fatal("historical domains changed")
	}
	for _, path := range []string{missingConfig, missingAnchor} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("rejected bootstrap created file", err)
		}
	}
	brokenAnchor := filepath.Join(t.TempDir(), "absent-parent", "anchor.db")
	if _, err := OpenGenerationFilesForBootstrap(t.Context(), missingConfig, brokenAnchor, document.Instance, 1<<20, time.Second); err == nil {
		t.Fatal("missing parent accepted")
	}
	if _, err := os.Lstat(missingConfig); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed second creation left first file", err)
	}
}

func TestGenerationExplicitLocalSchemaCreation(t *testing.T) {
	document, now := generationDocumentFixture(t)
	payload, approval, _ := localGenerationInput(t, document, nil, now)
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			for _, domain := range []generationDomain{pair.configuration, pair.anchor} {
				if err := domain.db.DeleteTable(generationTable); err != nil {
					t.Fatal(err)
				}
				scope, err := nosql.HandleTransactionScope(domain.db)
				if err != nil || scope != database.ExclusiveFileTransactions {
					t.Fatal("owner scope", err)
				}
				initializer, ok := domain.db.(database.ContextInitializer)
				if !ok {
					t.Fatal("local initialization capability missing")
				}
				failed := new(database.Tx)
				failed.CreateTable(generationTable)
				failed.Cmp(generationTable, []byte("identity"), []byte("absent expected value"))
				failed.Set(generationTable, []byte("identity"), []byte("uncommitted value"))
				if err := domain.db.UpdateContext(t.Context(), failed); !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatal("ordinary data transaction accepted schema", err)
				}
				if err := initializer.InitializeContext(t.Context(), failed); !errors.Is(err, database.ErrCompareFailed) {
					t.Fatal("failed bootstrap comparison", err)
				}
				clocked, ok := domain.db.(database.ContextClockedInitializer)
				if !ok {
					t.Fatal("missing clocked bootstrap capability")
				}
				expired := new(database.Tx)
				expired.CreateTable(generationTable)
				expired.Cmp(generationTable, []byte("identity"), nil)
				expired.AssertServerTimeWindow(time.Now().Add(-time.Hour), time.Now().Add(-time.Minute), time.Hour)
				expired.Set(generationTable, []byte("identity"), []byte("uncommitted"))
				if err := clocked.InitializeWithClockContext(t.Context(), expired); !errors.Is(err, database.ErrTimeConditionFailed) {
					t.Fatal("expired bootstrap", err)
				}
				if present, err := nosql.TableExists(domain.db, generationTable); err != nil || present {
					t.Fatal("failed transaction left its table", err)
				}
			}
			store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			prepared, err := store.PrepareLocalGeneration(t.Context(), payload, approval, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			if present, err := nosql.TableExists(pair.configuration.db, generationTable); err != nil || present {
				t.Fatal("preparation created table", err)
			}
			if _, err := store.ApplyGeneration(t.Context(), prepared, now); err != nil {
				t.Fatal("explicit local schema creation", err)
			}
			if _, err := store.ReadGeneration(t.Context(), now); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := nosql.HandleTransactionScope(nil); err == nil {
		t.Fatal("nil scope owner accepted")
	}
}
