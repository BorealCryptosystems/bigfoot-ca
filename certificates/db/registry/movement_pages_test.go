// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"
)

func storageMoves(n int) []GroupMove {
	moves := make([]GroupMove, n)
	source, destination := uuid.New(), uuid.New()
	for i := range moves {
		moves[i] = GroupMove{
			Fingerprint: sha256.Sum256(number(uint64(i + 1))),
			Facts:       sha256.Sum256(number(uint64(i + n + 1))),
			From:        source,
			To:          destination,
			Origin:      source,
		}
	}
	slices.SortFunc(moves, compareMove)
	return moves
}

// Exercise the storage boundary independently of the authenticated movement
// scenario. More than 128 leaves force the index itself to span pages.
func TestIssuerLargeMovement(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	entries := storageMoves(movePageEntries*movePageEntries + 1)
	raw, err := json.Marshal(entries)
	must(t, err)
	if len(raw) <= 4<<20 {
		t.Fatal("logical movement too small")
	}
	p, err := s.stageMoves(t.Context(), entries)
	must(t, err)
	root := p.root()
	must(t, p.finish(s.run(true, p.publish)))
	verify := func(s *Store) {
		t.Helper()
		must(t, s.run(false, func(tx transaction) error {
			tree, err := s.movementTree(tx, root)
			if err != nil {
				return err
			}
			if tree != p.tree {
				return ErrStore
			}
			key := s.config.index("group-tree", root[:])
			manifest, err := tx.get(key)
			if err != nil {
				return err
			}
			stored := len(key)*2 + len(manifest) + len(ownerKey(tree.ID))
			for i := range tree.Manifest.Pages {
				k := pageKey(tree.ID, i)
				v, err := tx.get(k)
				if err != nil || len(v) > objectPageBytes {
					return ErrStore
				}
				stored += len(k) + len(v)
			}
			t.Logf("movement logical=%d bytes physical key+value=%d bytes pages=%d digest=%x", len(raw), stored, tree.Manifest.Pages, root)
			index := 0
			last, err := s.visitMovementPage(t.Context(), tx, root, func(m GroupMove) error {
				if index >= len(entries) || entries[index] != m {
					return ErrStore
				}
				index++
				return nil
			})
			if err != nil || index != len(entries) || last != entries[index-1].Fingerprint {
				return ErrStore
			}
			for _, n := range []int{0, len(entries) / 2, len(entries) - 1} {
				v, ok, err := s.lookupMove(tx, root, entries[n].Fingerprint)
				if err != nil || !ok || v != entries[n] {
					return ErrStore
				}
			}
			if _, ok, err := s.lookupMove(tx, root, digest("unaffected")); err != nil || ok {
				return ErrStore
			}
			return nil
		}))
	}
	verify(s)
	must(t, s.Close())
	s = f.open(t)
	verify(s)
	must(t, s.Close())
	archive := filepath.Join(t.TempDir(), "archive")
	restored := filepath.Join(t.TempDir(), "restored")
	limits := backupLimits()
	freeze, err := FreezeBackup(t.Context(), f.dir, archive, f.c, limits)
	must(t, err)
	cfg, err := RestoreBackup(t.Context(), archive, restored, freeze, freeze.Digest(), limits)
	must(t, err)
	rs, err := Open(restored, cfg)
	must(t, err)
	defer func() { must(t, rs.Close()) }()
	verify(rs)
}

func TestMovementPageIntegrity(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	entries := storageMoves(2*movePageEntries + 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p, err := s.stageMoves(ctx, entries)
	must(t, err)
	cancel()
	if err = p.finish(s.run(true, p.publish)); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled publication", err)
	}
	must(t, s.run(false, func(tx transaction) error {
		for _, k := range [][]byte{stageKey(p.tree.ID), pageKey(p.tree.ID, 0), ownerKey(p.tree.ID)} {
			if err := requireAbsent(tx, k); err != nil {
				return err
			}
		}
		return nil
	}))
	p, err = s.stageMoves(t.Context(), entries)
	must(t, err)
	root := p.root()
	must(t, p.finish(s.run(true, p.publish)))
	second, err := s.stageMoves(t.Context(), entries)
	must(t, err)
	must(t, second.finish(s.run(true, second.publish)))
	if root != second.root() {
		t.Fatal("identity depends on physical allocation")
	}
	must(t, s.run(false, func(tx transaction) error {
		if err := requireAbsent(tx, pageKey(second.tree.ID, 0)); err != nil {
			return err
		}
		_, err := s.visitMovementPage(t.Context(), tx, root, nil)
		return err
	}))
	for _, name := range []string{"changed", "missing", "duplicate", "reordered"} {
		t.Run(name, func(t *testing.T) {
			rollback := errors.New("rollback corruption")
			err := s.run(true, func(tx transaction) error {
				key := pageKey(p.tree.ID, 0)
				other := pageKey(p.tree.ID, 1)
				data, err := tx.get(key)
				if err != nil {
					return err
				}
				copyData := slices.Clone(data)
				switch name {
				case "changed":
					copyData[0] ^= 1
					err = tx.set(key, copyData)
				case "missing":
					err = tx.del(key)
				case "duplicate", "reordered":
					otherData, readErr := tx.get(other)
					if readErr != nil {
						return readErr
					}
					err = tx.set(key, otherData)
					if err == nil && name == "reordered" {
						err = tx.set(other, copyData)
					}
				}
				if err != nil {
					return err
				}
				if _, _, err = s.lookupMove(tx, root, entries[0].Fingerprint); !errors.Is(err, ErrStore) {
					return ErrInvalid
				}
				if _, err = s.visitMovementPage(t.Context(), tx, root, nil); !errors.Is(err, ErrStore) {
					return ErrInvalid
				}
				return rollback
			})
			if !errors.Is(err, rollback) {
				t.Fatal("damaged tree did not fail closed", err)
			}
		})
	}
}
