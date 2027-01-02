// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"

	"github.com/google/uuid"
)

const movePageEntries = 128

// The approval covers the entire ordered tree, including each child's
// position, final fingerprint and digest, independently of the storage ID.
type movementManifest struct {
	Version              int
	Count, Pages, Length uint64
	Root                 Digest
}

type movementTree struct {
	ID       uuid.UUID
	Manifest movementManifest
}

type movePage struct {
	Entries  []GroupMove  `json:"entries,omitempty"`
	Children []moveBranch `json:"children,omitempty"`
}

type moveBranch struct {
	Last  Digest
	Page  Digest
	Index uint64
}

func compareMove(a, b GroupMove) int { return bytes.Compare(a.Fingerprint[:], b.Fingerprint[:]) }

type stagedMovement struct {
	*preparedObject
	tree movementTree
}

func (p stagedMovement) root() Digest {
	if p.preparedObject == nil {
		return Digest{}
	}
	return publicHash(p.tree.Manifest)
}

// Reuse the ordinary preparation namespace. Each variable-length page
// carries a complete branch or leaf, so point lookups read only its path.
func (s *Store) stageMoves(ctx context.Context, moves []GroupMove) (stagedMovement, error) {
	if len(moves) == 0 {
		return stagedMovement{}, nil
	}
	p := stagedMovement{preparedObject: &preparedObject{store: s, ctx: ctx}}
	var level []moveBranch
	save := func(page movePage, last Digest) error {
		data, err := json.Marshal(page)
		if err != nil || len(data) > objectPageBytes {
			return ErrInvalid
		}
		branch := moveBranch{Last: last, Page: sha256.Sum256(data), Index: p.manifest.Pages}
		p.buf = data
		if err = p.flush(); err != nil {
			return err
		}
		p.tree.Manifest.Length += uint64(len(data))
		level = append(level, branch)
		return nil
	}
	for batch := range slices.Chunk(moves, movePageEntries) {
		if err := save(movePage{Entries: batch}, batch[len(batch)-1].Fingerprint); err != nil {
			return stagedMovement{}, p.finish(err)
		}
	}
	for len(level) > 1 {
		children := level
		level = nil
		for batch := range slices.Chunk(children, movePageEntries) {
			if err := save(movePage{Children: batch}, batch[len(batch)-1].Last); err != nil {
				return stagedMovement{}, p.finish(err)
			}
		}
	}
	p.tree.ID = p.manifest.ID
	m := &p.tree.Manifest
	m.Version = 1
	m.Pages = p.manifest.Pages
	m.Count = uint64(len(moves))
	m.Root = level[0].Page
	return p, nil
}

// A plan and the tree it references become visible together. A second
// preparation of the same content keeps the original immutable tree.
func (p stagedMovement) publish(tx transaction) error {
	if p.preparedObject == nil {
		return nil
	}
	root := p.root()
	key := p.store.config.index("group-tree", root[:])
	if _, err := tx.get(key); err == nil {
		_, err = p.store.visitMovementPage(p.ctx, tx, root, nil)
		return err
	} else if err != ErrMissing {
		return err
	}
	id := p.tree.ID
	stage, err := read[stagedObject](tx, stageKey(id))
	if err != nil || stage.Pages != p.tree.Manifest.Pages || !present(root) {
		return ErrStore
	}
	if _, err = p.tree.visit(p.ctx, tx, nil); err != nil {
		return err
	}
	if err = immutableBytes(tx, ownerKey(id), key); err != nil {
		return err
	}
	if tx.del(stageKey(id)) != nil {
		return ErrStore
	}
	return insert(tx, key, p.tree)
}

func (s *Store) movementTree(tx transaction, root Digest) (movementTree, error) {
	key := s.config.index("group-tree", root[:])
	tree, err := read[movementTree](tx, key)
	m := tree.Manifest
	if err != nil || !validID(tree.ID) || m.Version != 1 || !validCounter(m.Pages) || !validCounter(m.Count) || !validCounter(m.Length) || publicHash(m) != root {
		return movementTree{}, ErrStore
	}
	owner, err := tx.get(ownerKey(tree.ID))
	if err != nil || !bytes.Equal(owner, key) || requireAbsent(tx, stageKey(tree.ID)) != nil {
		return movementTree{}, ErrStore
	}
	return tree, nil
}

func (tree movementTree) page(tx transaction, ref Digest, index uint64) (movePage, int, error) {
	if index >= tree.Manifest.Pages {
		return movePage{}, 0, ErrStore
	}
	raw, err := tx.get(pageKey(tree.ID, index))
	var p movePage
	if err != nil || len(raw) > objectPageBytes || sha256.Sum256(raw) != ref || canonical(raw, &p) != nil ||
		(len(p.Children) == 0) == (len(p.Entries) == 0) || len(p.Entries)+len(p.Children) > movePageEntries {
		return movePage{}, 0, ErrStore
	}
	return p, len(raw), nil
}

func (s *Store) lookupMove(tx transaction, root, fingerprint Digest) (GroupMove, bool, error) {
	if !present(root) {
		return GroupMove{}, false, nil
	}
	tree, err := s.movementTree(tx, root)
	if err != nil {
		return GroupMove{}, false, err
	}
	ref, index := tree.Manifest.Root, tree.Manifest.Pages-1
	// A fanout of 128 requires at most ten levels for any uint64 count.
	for range 10 {
		page, _, err := tree.page(tx, ref, index)
		if err != nil {
			return GroupMove{}, false, err
		}
		if len(page.Entries) > 0 {
			i, found := slices.BinarySearchFunc(page.Entries, GroupMove{Fingerprint: fingerprint}, compareMove)
			if !found {
				return GroupMove{}, false, nil
			}
			return page.Entries[i], true, nil
		}
		pos, _ := slices.BinarySearchFunc(page.Children, fingerprint, func(a moveBranch, b Digest) int { return bytes.Compare(a.Last[:], b[:]) })
		if pos >= len(page.Children) {
			return GroupMove{}, false, nil
		}
		ref, index = page.Children[pos].Page, page.Children[pos].Index
	}
	return GroupMove{}, false, ErrStore
}

func (s *Store) visitMovementPage(ctx context.Context, tx transaction, root Digest, visit func(GroupMove) error) (Digest, error) {
	tree, err := s.movementTree(tx, root)
	if err != nil {
		return Digest{}, err
	}
	return tree.visit(ctx, tx, visit)
}

func (tree movementTree) visit(ctx context.Context, tx transaction, visit func(GroupMove) error) (Digest, error) {
	m := tree.Manifest
	var count, pages, length uint64
	var last Digest
	var walk func(Digest, uint64, int) error
	walk = func(ref Digest, index uint64, depth int) error {
		if depth > 10 || pages >= m.Pages {
			return ErrStore
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		p, size, err := tree.page(tx, ref, index)
		if err != nil {
			return err
		}
		pages++
		length += uint64(size)
		for _, b := range p.Children {
			if b.Index >= index {
				return ErrStore
			}
			if err = walk(b.Page, b.Index, depth+1); err != nil {
				return err
			}
			if last != b.Last {
				return ErrStore
			}
		}
		for _, move := range p.Entries {
			if count >= m.Count || bytes.Compare(last[:], move.Fingerprint[:]) >= 0 {
				return ErrStore
			}
			if visit != nil {
				if err = visit(move); err != nil {
					return err
				}
			}
			count++
			last = move.Fingerprint
		}
		return nil
	}
	if err := walk(m.Root, m.Pages-1, 1); err != nil {
		return Digest{}, err
	}
	if count != m.Count || pages != m.Pages || length != m.Length || requireAbsent(tx, pageKey(tree.ID, m.Pages)) != nil {
		return Digest{}, ErrStore
	}
	return last, ctx.Err()
}
