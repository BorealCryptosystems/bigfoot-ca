// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Observe real filesystem progress at existing context boundaries. No backend,
// signer or transaction is replaced. Process exit deliberately bypasses defers.
type interruptedRestoreContext struct {
	context.Context
	target string
	cut    string
	exit   bool
	seen   bool
}

func (c *interruptedRestoreContext) Err() error {
	if err := c.Context.Err(); err != nil {
		return err
	}
	var ready bool
	if c.cut == "copy" {
		matches, _ := filepath.Glob(filepath.Join(c.target, ".restore-*", dataDir))
		ready = len(matches) == 1
	} else {
		_, err := os.Lstat(filepath.Join(c.target, c.cut))
		ready = err == nil
	}
	if !ready {
		return nil
	}
	c.seen = true
	if c.exit {
		os.Exit(92)
	}
	return context.Canceled
}

func TestRestoreCancellationCleanup(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		archive := filepath.Join(t.TempDir(), "archive")
		f, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
		must(t, err)
		for _, cut := range []string{"copy", dataDir, bindingFile, sealedFile} {
			t.Run(cut, func(t *testing.T) {
				target := filepath.Join(t.TempDir(), "target")
				ctx := &interruptedRestoreContext{Context: t.Context(), target: target, cut: cut}
				cfg, err := RestoreBackup(ctx, archive, target, f, f.Digest(), backupLimits())
				if !ctx.seen || !errors.Is(err, context.Canceled) || cfg != (Config{}) {
					t.Fatalf("incorrect interrupted result: seen=%v error=%v", ctx.seen, err)
				}
				if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("incomplete target retained", err)
				}
			})
		}
	})
}

func TestRestoreInterruptedProcess(t *testing.T) {
	if archive := os.Getenv("BIGFOOT_TEST_RESTORE_ARCHIVE"); archive != "" {
		f, err := metadata[FrozenInventory](archive, frozenFile)
		must(t, err)
		target := os.Getenv("BIGFOOT_TEST_RESTORE_TARGET")
		ctx := &interruptedRestoreContext{
			Context: t.Context(), target: target,
			cut: os.Getenv("BIGFOOT_TEST_RESTORE_CUT"), exit: true,
		}
		_, err = RestoreBackup(ctx, archive, target, f, f.Digest(), backupLimits())
		t.Fatalf("child failed to reach abrupt stop: %v", err)
	}
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		archive := filepath.Join(t.TempDir(), "archive")
		f, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
		must(t, err)
		for _, cut := range []string{"copy", dataDir, bindingFile, sealedFile} {
			t.Run(cut, func(t *testing.T) {
				target := filepath.Join(t.TempDir(), "target")
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRestoreInterruptedProcess$", "-test.timeout=300s")
				cmd.Env = append(os.Environ(), "BIGFOOT_TEST_RESTORE_ARCHIVE="+archive,
					"BIGFOOT_TEST_RESTORE_TARGET="+target, "BIGFOOT_TEST_RESTORE_CUT="+cut)
				output, err := cmd.CombinedOutput()
				var ended *exec.ExitError
				if !errors.As(err, &ended) || ended.ExitCode() != 92 {
					t.Fatalf("child did not stop at requested cut: %v %s", err, output)
				}
				if _, err := Open(target, site.c); err == nil {
					t.Fatal("partial installation opened")
				}
				if _, err := Resume(target, site.c.Site, site.csr, site.prove); err == nil {
					t.Fatal("initialization resumed a partial restoration")
				}
				if _, err := RestoreBackup(t.Context(), archive, target, f, f.Digest(), backupLimits()); err != ErrConflict {
					t.Fatal("partial installation resumed", err)
				}
				// The process is dead and the output is confined to this test's
				// private directory. Operator cleanup does not touch the source.
				must(t, os.RemoveAll(target))
			})
		}
	})
}
