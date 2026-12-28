// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func backupLimits() RecoveryLimits {
	return RecoveryLimits{MaxRows: 2000, MaxFiles: 64, MaxBytes: 32 << 20, MaxOpen: 32, MaxScopes: 10}
}

func TestRestoreGuardedEffects(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		_, issued := deliveryFixture(t, g, s, e)
		known := observeState(t, g, s, issued.ID, EffectIssued)
		a, _ := plan(t, e, 41, "uncommitted")
		b, tbs := plan(t, e, 42, "after signature")
		cancelled, err := s.Reserve(a)
		must(t, err)
		id, err := s.Reserve(b)
		must(t, err)
		f := describeGuard(t, g, s, id, guardBinding(s))
		winning, err := g.engage(t.Context(), f)
		must(t, err)
		must(t, f.dispatch(t.Context()))
		_ = sign(t, e, tbs)
		g.release(winning)
		uncertain := observeState(t, g, s, id, EffectUncertain)
		archive, target := filepath.Join(t.TempDir(), "frozen"), filepath.Join(t.TempDir(), "restored")
		limits := backupLimits()
		if _, err = FreezeBackup(t.Context(), site.dir, archive, site.c, limits); err == nil {
			t.Fatal("accepted active source")
		}
		must(t, s.Close())
		frozen, err := FreezeBackup(t.Context(), site.dir, archive, site.c, limits)
		must(t, err)
		if len(frozen.Open) != 2 {
			t.Fatal("missing unfinished operations")
		}
		cfg, err := RestoreBackup(t.Context(), archive, target, frozen, frozen.Digest(), limits)
		must(t, err)
		if cfg != site.c {
			t.Fatal("restore changed registry identity or epoch")
		}
		if _, err = RestoreBackup(t.Context(), archive, target, frozen, frozen.Digest(), limits); err != ErrConflict {
			t.Fatal("existing target accepted", err)
		}
		original := site.dir
		site.dir = target
		s = site.open(t)
		g = guardOpen(t, s)
		observeState(t, g, s, cancelled, EffectRejected)
		if observeState(t, g, s, id, EffectUncertain) != uncertain || observeState(t, g, s, issued.ID, EffectIssued) != known {
			t.Fatal("restore changed uncertainty or a durable result")
		}
		got, err := s.Receipt(issued.ID)
		must(t, err)
		if !reflect.DeepEqual(got, issued) {
			t.Fatal("changed issued certificate or chain")
		}
		for _, req := range []Request{a, b} {
			if _, err = s.Reserve(req); err == nil {
				t.Fatal("restore released a consumed identifier or serial")
			}
		}
		must(t, s.Close())
		again, err := FreezeBackup(t.Context(), original, filepath.Join(t.TempDir(), "unchanged"), cfg, limits)
		must(t, err)
		if again.Digest() != frozen.Digest() {
			t.Fatal("original changed")
		}
	})
}

func TestRestorePublication(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, crlFirstURL)
		rev, _ := crlIssue(t, s, e, ref, 41)
		rev.Reason = 1
		must(t, s.RecordRevocation(rev))
		published := crlPublish(t, s, e, ref)
		head := crlRead(t, s, ref)
		must(t, s.Close())
		archive, target := filepath.Join(t.TempDir(), "archive"), filepath.Join(t.TempDir(), "target")
		frozen, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
		must(t, err)
		cfg, err := RestoreBackup(t.Context(), archive, target, frozen, frozen.Digest(), backupLimits())
		must(t, err)
		site.dir, site.c = target, cfg
		s = site.open(t)
		if !reflect.DeepEqual(crlRead(t, s, ref), head) {
			t.Fatal("restore changed CRL numbers or publication state")
		}
		got, err := s.PublishedCRL(ref, clock())
		must(t, err)
		if !bytes.Equal(got, published) {
			t.Fatal("restore changed published bytes")
		}
		if _, err = s.PublishedCRL(ref, clock().Add(24*time.Hour)); err == nil {
			t.Fatal("served expired CRL")
		}
		must(t, s.Close())
		again, err := FreezeBackup(t.Context(), target, filepath.Join(t.TempDir(), "next"), cfg, backupLimits())
		must(t, err)
		if again.Digest() != frozen.Digest() {
			t.Fatal("restore changed durable facts")
		}
	})
}

func TestRestoreDamagedArchive(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		archive, target := filepath.Join(t.TempDir(), "archive"), filepath.Join(t.TempDir(), "target")
		frozen, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
		must(t, err)
		must(t, os.Truncate(filepath.Join(archive, backupLedger), 1))
		cfg, err := RestoreBackup(t.Context(), archive, target, frozen, frozen.Digest(), backupLimits())
		if err == nil || cfg != (Config{}) {
			t.Fatal("accepted truncated archive")
		}
		if _, err = os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("incomplete target not cleaned", err)
		}
	})
}

func TestRestoreLaterPublication(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, crlFirstURL)
		must(t, s.Close())
		archive, target := filepath.Join(t.TempDir(), "archive"), filepath.Join(t.TempDir(), "target")
		old, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
		must(t, err)
		s = site.open(t)
		_ = crlPublish(t, s, e, ref)
		must(t, s.Close())
		final, err := FreezeBackup(t.Context(), site.dir, filepath.Join(t.TempDir(), "last"), site.c, backupLimits())
		must(t, err)
		if final.Digest() == old.Digest() {
			t.Fatal("fixture did not change")
		}
		for _, inventory := range []FrozenInventory{old, final} {
			if _, err = RestoreBackup(t.Context(), archive, target, inventory, final.Digest(), backupLimits()); err == nil {
				t.Fatal("old archive accepted against final seal")
			}
			if _, err = os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("stale archive created target")
			}
		}
	})
}

func TestRestorePeerCoverage(t *testing.T) {
	site, peer := initFixture(t, Bolt), initFixture(t, Bolt)
	s, other := site.open(t), peer.open(t)
	guardIssuer(t, other, peer)
	guardOpen(t, s, other)
	must(t, s.Close())
	must(t, other.Close())
	for _, item := range []*fixture{&site, &peer} {
		archive, target := filepath.Join(t.TempDir(), "archive"), filepath.Join(t.TempDir(), "target")
		f, err := FreezeBackup(t.Context(), item.dir, archive, item.c, backupLimits())
		must(t, err)
		cfg, err := RestoreBackup(t.Context(), archive, target, f, f.Digest(), backupLimits())
		must(t, err)
		item.dir, item.c = target, cfg
	}
	s, other = site.open(t), peer.open(t)
	if _, err := NewGuard([]*Store{s}, 300*time.Second, 16); err == nil {
		t.Fatal("restore forgot a required participant")
	}
	guardOpen(t, s, other)
}

func TestRestoreOperatorBoundaries(t *testing.T) {
	site := initFixture(t, Bolt)
	archive := filepath.Join(t.TempDir(), "archive")
	f, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
	must(t, err)
	for _, kind := range []string{"missing-seal", "wrong-seal", "limits", "cancelled", "nil-context", "inside-archive", "existing"} {
		t.Run(kind, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "target")
			ctx := t.Context()
			seal, limits := f.Digest(), backupLimits()
			switch kind {
			case "missing-seal":
				seal = Digest{}
			case "wrong-seal":
				seal = digest("unrelated archive")
			case "limits":
				limits.MaxRows = 1
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-context":
				ctx = nil
			case "inside-archive":
				target = filepath.Join(archive, "target")
			case "existing":
				must(t, makeSite(target))
				must(t, os.WriteFile(filepath.Join(target, "keep"), []byte("preserved"), 0600))
			}
			if _, err := RestoreBackup(ctx, archive, target, f, seal, limits); err == nil {
				t.Fatal("accepted invalid restoration")
			}
			if kind == "existing" {
				got, err := os.ReadFile(filepath.Join(target, "keep"))
				must(t, err)
				if string(got) != "preserved" {
					t.Fatal("existing output changed")
				}
			} else if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refused request left a target")
			}
		})
	}
}
