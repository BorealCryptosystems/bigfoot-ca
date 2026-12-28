// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupFailureCleansOwnedArchive(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		guardIssuer(t, s, f)
		must(t, s.Close())
		limits := backupLimits()
		limits.MaxRows = 1
		archive := filepath.Join(t.TempDir(), "archive")
		if _, err := FreezeBackup(t.Context(), f.dir, archive, f.c, limits); err == nil {
			t.Fatal("row bound was ignored")
		}
		if _, err := os.Lstat(archive); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("incomplete owned archive retained", err)
		}
		// Failure releases ownership; a complete bounded backup can follow.
		frozen, err := FreezeBackup(t.Context(), f.dir, archive, f.c, backupLimits())
		must(t, err)
		if frozen.Digest() == (Digest{}) {
			t.Fatal("missing public seal")
		}
		before := snapshot(t, archive)
		if _, err := FreezeBackup(t.Context(), f.dir, archive, f.c, backupLimits()); err == nil {
			t.Fatal("existing archive accepted")
		}
		if snapshot(t, archive) != before {
			t.Fatal("existing archive changed on refusal")
		}
	})
}
