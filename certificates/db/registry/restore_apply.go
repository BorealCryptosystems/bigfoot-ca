// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

func checkLiveMode(tx transaction, c Config, importing bool) error {
	return checkMode(tx, c, importing)
}

func checkLiveFiles(tx transaction, dir string, c Config, importing bool) error {
	if err := checkRestoreFiles(dir, c); err != nil {
		return err
	}
	return checkMode(tx, c, importing)
}

// An unfinished installation from the former multi-step format is not a
// runnable store. It must never be mistaken for a completed manual restore.
func checkRestoreFiles(dir string, _ Config) error {
	if _, err := os.Lstat(filepath.Join(dir, "restore.json")); !errors.Is(err, os.ErrNotExist) {
		return ErrStore
	}
	return nil
}

// Only reservations which provably never dispatched are rejected. Uncertain
// effects and known results remain unchanged and their identifiers stay used.
// No signature, publication or provider call is made during restoration.
func rejectRestoredReservations(ctx context.Context, dir string, f FrozenInventory) (out error) {
	db, err := openDB(filepath.Join(dir, dataDir), f.Config.Site.Engine, false, false)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.close(); err != nil {
			out = errors.Join(out, ErrStore, err)
		}
	}()
	s := &Store{config: f.Config}
	return db.update(func(tx transaction) error {
		if err := checkMode(tx, f.Config, false); err != nil {
			return err
		}
		seal := f.Digest()
		for _, op := range f.Open {
			if err := ctx.Err(); err != nil {
				return err
			}
			if op.State != EffectReserved {
				continue
			}
			v, err := s.reservation(tx, op.ID)
			if err != nil {
				return err
			}
			e, err := s.effect(tx, v)
			if err != nil || e.State != EffectReserved || e.Dispatched {
				return ErrConflict
			}
			e.Plan = intent{ID: v.ID, Domain: s.config.Site.Domain, Request: publicHash(v), Authorization: seal}
			e.Commitment = publicHash(e.Plan)
			e.Recovery = seal
			e.At = time.Now().UTC()
			if err = s.rejectEffect(tx, e, v); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
}
