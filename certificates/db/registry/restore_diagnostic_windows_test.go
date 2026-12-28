// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A real filesystem handle denies deletion of the staged part. The context
// checks already present in copying provide synchronization without polling,
// replacing the store, or adding a production failure-injection hook.
type heldRestoreContext struct {
	context.Context
	t      *testing.T
	target string
	part   string
	handle windows.Handle
}

func (c *heldRestoreContext) Err() error {
	if err := c.Context.Err(); err != nil {
		return err
	}
	if c.handle != windows.InvalidHandle {
		return nil
	}
	paths, err := filepath.Glob(filepath.Join(c.target, ".restore-*", c.part))
	must(c.t, err)
	if len(paths) == 0 {
		return nil
	}
	if len(paths) != 1 {
		c.t.Fatal("ambiguous restore staging fixture")
	}
	info, err := os.Lstat(paths[0])
	must(c.t, err)
	c.handle = holdStagingPath(c.t, paths[0], info.IsDir())
	return nil
}

func TestWindowsRestorePreservesInstallationDiagnostic(t *testing.T) {
	for _, engine := range []Engine{Bolt, BadgerV1, BadgerV2} {
		parts := []string{dataDir}
		if engine == Bolt {
			parts = append(parts, backupAux)
		}
		for _, part := range parts {
			t.Run(string(engine)+"/"+part, func(t *testing.T) {
				site := initFixture(t, engine)
				if part == backupAux {
					ancillaryFixture(t, site.dir, engine)
				}
				archive := filepath.Join(t.TempDir(), "archive")
				target := filepath.Join(t.TempDir(), "isolated")
				limits := backupLimits()
				frozen, err := FreezeBackup(t.Context(), site.dir, archive, site.c, limits)
				must(t, err)
				ctx := &heldRestoreContext{
					Context: t.Context(),
					t:       t,
					target:  target,
					part:    part,
					handle:  windows.InvalidHandle,
				}
				t.Cleanup(func() {
					if ctx.handle != windows.InvalidHandle {
						if err := windows.CloseHandle(ctx.handle); err != nil {
							t.Error(err)
						}
					}
				})
				_, err = RestoreBackup(ctx, archive, target, frozen, frozen.Digest(), limits)
				if ctx.handle == windows.InvalidHandle {
					t.Fatal("fixture did not hold the staged part")
				}
				if !errors.Is(err, ErrUncertain) || !errors.Is(err, ErrStore) ||
					!strings.Contains(err.Error(), "rename (system code 32)") ||
					strings.Contains(err.Error(), target) || strings.Contains(err.Error(), archive) {
					t.Fatalf("lost end-to-end restoration diagnostic: %v", err)
				}
				for _, name := range []string{part, configFile} {
					if _, err := os.Lstat(filepath.Join(target, name)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("refused restoration exposed %s", name)
					}
				}
				// The new target is never runnable after the failed installation.
				if _, err := Open(target, site.c); err == nil {
					t.Fatal("opened failed restoration")
				}
				must(t, windows.CloseHandle(ctx.handle))
				ctx.handle = windows.InvalidHandle
				// After releasing the independent obstruction, the operator can
				// remove the incomplete output. There is no application resume.
				must(t, os.RemoveAll(target))
			})
		}
	}
}
