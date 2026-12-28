// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strconv"
	"testing"
)

func TestRestorePendingPublication(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, staged := range []bool{false, true} {
			t.Run(strconv.FormatBool(staged), func(t *testing.T) {
				site := initFixture(t, engine)
				s := site.open(t)
				e := primary(t, s, site)
				ref := crlRegister(t, s, e, crlFirstURL)
				previous := crlPublish(t, s, e, ref)
				r, tbs := crlPrepare(t, s, e, ref)
				must(t, s.ReserveCRL(r))
				der := sign(t, e, tbs)
				if staged {
					must(t, s.StoreCRL(r, der, clock()))
				}
				must(t, s.Close())
				archive, target := filepath.Join(t.TempDir(), "archive"), filepath.Join(t.TempDir(), "target")
				f, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
				must(t, err)
				_, err = RestoreBackup(t.Context(), archive, target, f, f.Digest(), backupLimits())
				must(t, err)
				site.dir = target
				s = site.open(t)
				// Opening for inspection does not mutate the restored snapshot.
				before := crlRead(t, s, ref)
				if before.Pending == nil || *before.Pending != r {
					t.Fatal("read-only open changed publication state")
				}
				must(t, s.cleanIncompleteCRLs())
				h := crlRead(t, s, ref)
				if h.Reserved != "2" || (h.Pending != nil) != staged {
					t.Fatal("restored publication retained a dead reservation or lost durable bytes")
				}
				got, err := s.PublishedCRL(ref, clock())
				must(t, err)
				if !bytes.Equal(got, previous) {
					t.Fatal("previous published evidence changed")
				}
				if err := s.ReserveCRL(r); err != ErrConflict {
					t.Fatal("restoration allowed a repeated signing call", err)
				}
				if staged {
					got, err := s.StagedCRL(r, clock())
					must(t, err)
					if !bytes.Equal(got, der) {
						t.Fatal("known result changed")
					}
					must(t, s.ConfirmCRL(r, map[string][]byte{crlFirstURL: got}, clock()))
				} else if err := s.StoreCRL(r, der, clock()); err != ErrConflict {
					t.Fatal("late bytes restored the stopped operation", err)
				}
				crlPublish(t, s, e, ref)
				if crlRead(t, s, ref).Published.Number != "3" {
					t.Fatal("new publication reused a consumed number")
				}
			})
		}
	})
}

// A deterministic cancellation boundary; real nosql stores and transactions
// remain in use. With stop zero this counts checks without cancelling.
type restoreCountContext struct {
	context.Context
	calls int
	stop  int
}

func (c *restoreCountContext) Err() error {
	c.calls++
	if c.stop > 0 && c.calls >= c.stop {
		return context.Canceled
	}
	return c.Context.Err()
}

func TestRestoreReservationCancellationAtomic(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		for _, serial := range []uint64{91, 92} {
			r, _ := plan(t, e, serial, "uncommitted-"+strconv.FormatUint(serial, 10))
			_, err := s.Reserve(r)
			must(t, err)
		}
		must(t, s.Close())
		archive := filepath.Join(t.TempDir(), "archive")
		f, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
		must(t, err)
		if len(f.Open) != 2 {
			t.Fatal("expected two reservations")
		}
		target := filepath.Join(t.TempDir(), "target")
		must(t, makeSite(target))
		path := filepath.Join(target, dataDir)
		must(t, makeSite(path))
		must(t, loadBackup(t.Context(), archive, path, f, backupLimits()))
		ctx := &restoreCountContext{Context: t.Context(), stop: 2}
		err = rejectRestoredReservations(ctx, target, f)
		if !errors.Is(err, context.Canceled) || ctx.calls != 2 {
			t.Fatal("cancellation did not interrupt the second reservation", err)
		}
		db, err := openDB(path, engine, false, true)
		must(t, err)
		defer func() { must(t, db.close()) }()
		copied := &Store{config: f.Config}
		must(t, db.view(func(tx transaction) error {
			for _, op := range f.Open {
				v, err := copied.reservation(tx, op.ID)
				if err != nil {
					return err
				}
				e, err := copied.effect(tx, v)
				if err != nil || e.State != EffectReserved {
					t.Fatal("partial rejection committed", err)
				}
			}
			return nil
		}))
	})
}

func TestRestoreAncillaryCancellationDiagnostic(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		ancillaryFixture(t, site.dir, engine)
		archive := filepath.Join(t.TempDir(), "archive")
		f, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
		must(t, err)
		counter := &restoreCountContext{Context: t.Context()}
		db, err := openDB(filepath.Join(site.dir, dataDir), engine, false, true)
		must(t, err)
		s := &Store{config: site.c}
		must(t, db.view(func(tx transaction) error {
			_, err := s.inventory(counter, tx, backupLimits(), io.Discard)
			return err
		}))
		must(t, db.close())
		ctx := &restoreCountContext{Context: t.Context(), stop: counter.calls + 1}
		err = verifyInstalled(ctx, site.dir, f, backupLimits())
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrStore) || ctx.calls != ctx.stop {
			t.Fatal("ancillary cancellation diagnostic lost", err)
		}
	})
}
