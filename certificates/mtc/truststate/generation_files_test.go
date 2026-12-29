// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func generationFileHash(t *testing.T, path string) [32]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(data)
}

func generationEmptyFiles(t *testing.T) (string, string) {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "configuration.db")
	anchorPath := filepath.Join(t.TempDir(), "anchor.db")
	for _, path := range []string{configPath, anchorPath} {
		owner, err := nosql.New(nosql.BBoltDriver, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := owner.CreateTable(generationTable); err != nil {
			t.Fatal(err)
		}
		if err := owner.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return configPath, anchorPath
}

func TestGenerationFilesInspectionAndExplicitCompletion(t *testing.T) {
	document, now := generationDocumentFixture(t)
	configPath, anchorPath := generationEmptyFiles(t)
	beforeConfig, beforeAnchor := generationFileHash(t, configPath), generationFileHash(t, anchorPath)
	if _, err := OpenGenerationFilesForInspection(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second); !errors.Is(err, ErrGenerationUninitialized) {
		t.Fatal("empty file domains admitted", err)
	}
	if generationFileHash(t, configPath) != beforeConfig || generationFileHash(t, anchorPath) != beforeAnchor {
		t.Fatal("empty inspection changed bytes")
	}
	files, err := OpenGenerationFilesForUpdate(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	payload, approval, _ := localGenerationInput(t, document, nil, now)
	prepared, err := files.PrepareLocalGeneration(t.Context(), payload, approval, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := prepared.pair.anchor.encodeComplete(prepared.security, prepared.payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := prepared.pair.anchor.publish(t.Context(), prepared.before.anchor, anchor); err != nil {
		t.Fatal(err)
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	beforeConfig, beforeAnchor = generationFileHash(t, configPath), generationFileHash(t, anchorPath)
	if _, err := OpenGenerationFilesForInspection(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second); !errors.Is(err, ErrGenerationIncomplete) {
		t.Fatal("inspection completed interrupted generation", err)
	}
	heads, err := ReadGenerationFileHeads(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil || heads.PolicyVersion != document.PolicyVersion || heads.Digest != approval.Digest {
		t.Fatal("dominant interrupted heads not exported", heads, err)
	}
	if _, err := OpenGenerationFilesForUse(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second); !errors.Is(err, ErrGenerationIncomplete) {
		t.Fatal("ordinary file use repaired incomplete metadata", err)
	}
	if generationFileHash(t, configPath) != beforeConfig || generationFileHash(t, anchorPath) != beforeAnchor {
		t.Fatal("interrupted inspection changed bytes")
	}
	files, err = OpenGenerationFilesForUpdate(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err = files.PrepareLocalGeneration(t.Context(), payload, approval, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	result, err := files.ApplyGeneration(t.Context(), prepared, now)
	if err != nil || result.Application != GenerationMetadataCompleted {
		t.Fatal("explicit completion failed", err)
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	if err := files.Close(); err != nil {
		t.Fatal("second close", err)
	}
	beforeConfig, beforeAnchor = generationFileHash(t, configPath), generationFileHash(t, anchorPath)
	reader, err := OpenGenerationFilesForInspection(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadGeneration(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	tx := new(database.Tx)
	tx.Set(generationTable, []byte("forbidden"), []byte("value"))
	if err := reader.GenerationStore.pair.configuration.db.UpdateContext(t.Context(), tx); err == nil {
		t.Fatal("native handle not read-only")
	}
	if _, err := reader.PrepareLocalGeneration(t.Context(), payload, approval, nil, now); err == nil {
		t.Fatal("inspection prepared mutation")
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if generationFileHash(t, configPath) != beforeConfig || generationFileHash(t, anchorPath) != beforeAnchor {
		t.Fatal("read-only handle changed files")
	}
	user, err := OpenGenerationFilesForUse(t.Context(), configPath, anchorPath, document.Instance, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := user.PrepareLocalGeneration(t.Context(), payload, approval, nil, now); err == nil {
		t.Fatal("ordinary file user obtained administrative permission")
	}
	if _, err := user.ReadGeneration(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if err := user.Close(); err != nil {
		t.Fatal(err)
	}

}

func TestGenerationFilesRefuseMissingHistoricalAndAliases(t *testing.T) {
	document, _ := generationDocumentFixture(t)
	configPath, anchorPath := generationEmptyFiles(t)
	missing := filepath.Join(t.TempDir(), "absent.db")
	for _, open := range []func(context.Context, string, string, TrustInstancePin, int, time.Duration) (*GenerationFiles, error){
		OpenGenerationFilesForInspection, OpenGenerationFilesForUse, OpenGenerationFilesForUpdate,
	} {
		if _, err := open(t.Context(), missing, anchorPath, document.Instance, 1<<20, time.Second); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("missing file created", err)
		}
		if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("missing file became present", err)
		}
		if _, err := open(t.Context(), configPath, configPath, document.Instance, 1<<20, time.Second); err == nil {
			t.Fatal("same path accepted")
		}
	}
	alias := filepath.Join(t.TempDir(), "alias.db")
	if err := os.Link(configPath, alias); err != nil {
		t.Fatal("cannot exercise hard-link identity", err)
	}
	if _, err := OpenGenerationFilesForUpdate(t.Context(), configPath, alias, document.Instance, 1<<20, time.Second); err == nil {
		t.Fatal("same physical file accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := OpenGenerationFilesForInspection(ctx, configPath, anchorPath, document.Instance, 1<<20, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled inspection", err)
	}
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
	if _, err := OpenGenerationFilesForInspection(t.Context(), legacyConfig, legacyAnchor, document.Instance, 1<<20, time.Second); err == nil {
		t.Fatal("historical format adopted")
	}
	if generationFileHash(t, legacyConfig) != configHash || generationFileHash(t, legacyAnchor) != anchorHash {
		t.Fatal("historical state changed")
	}
}
