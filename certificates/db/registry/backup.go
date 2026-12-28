// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
)

func independentPath(src, dst string) bool {
	if !filepath.IsAbs(src) || !filepath.IsAbs(dst) || src != filepath.Clean(src) || dst != filepath.Clean(dst) {
		return false
	}
	a, err := filepath.EvalSymlinks(src)
	if err != nil || a != src {
		return false
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dst))
	if err != nil || parent != filepath.Dir(dst) {
		return false
	}
	rel, err := filepath.Rel(a, dst)
	if err != nil {
		return !strings.EqualFold(filepath.VolumeName(src), filepath.VolumeName(dst))
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// FreezeBackup takes exclusive local ownership of a stopped, already
// initialized site. The operator must first drain producers and stop all
// ancillary writers. Protect the returned seal independently of this new,
// private archive. It contains no startup marker and cannot be served.
// An incomplete archive created by this call is removed on failure. Once its
// inventory is durable, cleanup or output failures do not remove that result.
func FreezeBackup(ctx context.Context, sourceDir, archiveDir string, c Config, limits RecoveryLimits) (out FrozenInventory, err error) {
	if err := recoveryContext(ctx); err != nil {
		return out, err
	}
	if !limits.valid() || !c.valid() || !independentPath(sourceDir, archiveDir) {
		return out, ErrInvalid
	}
	owner, err := acquire(sourceDir, c.Site)
	if err != nil {
		return out, err
	}
	defer func() {
		if owner.Close() != nil {
			out = FrozenInventory{}
			err = ErrStore
		}
	}()
	for _, name := range []string{bindingFile, sealedFile, configFile} {
		if matches(sourceDir, name, c) != nil {
			return out, ErrConflict
		}
	}
	path := filepath.Join(sourceDir, dataDir)
	if !privateDir(path) || checkRestoreFiles(sourceDir, c) != nil {
		return out, ErrStore
	}
	b, err := openDB(path, c.Site.Engine, false, true)
	if err != nil {
		return out, err
	}
	defer func() {
		if b.close() != nil {
			out = FrozenInventory{}
			err = ErrStore
		}
	}()
	if makeSite(archiveDir) != nil {
		return out, ErrConflict
	}
	complete := false
	defer func() {
		if !complete {
			out = FrozenInventory{}
			// Only this call's newly created directory is owned here. Its
			// ancestors must remain under the operator's exclusive control.
			if os.RemoveAll(archiveDir) != nil {
				err = errors.Join(err, ErrStore)
			}
		}
	}()
	if !privateDir(archiveDir) {
		return out, ErrStore
	}
	file, err := os.OpenFile(filepath.Join(archiveDir, backupLedger), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return out, ErrStore
	}
	s := &Store{config: c}
	err = b.view(func(tx transaction) error {
		if err := checkLiveFiles(tx, sourceDir, c, false); err != nil {
			return err
		}
		out, err = s.inventory(ctx, tx, limits, file)
		return err
	})
	syncErr := file.Sync()
	if file.Close() != nil || syncErr != nil || err != nil {
		if err == nil {
			err = ErrStore
		}
		return FrozenInventory{}, err
	}
	if out.Ancillary, err = copyAncillary(ctx, sourceDir, archiveDir, c.Site.Engine, limits); err != nil {
		return FrozenInventory{}, err
	}
	if present(c.Site.Source) && !present(out.Ancillary) {
		return FrozenInventory{}, ErrStore
	}
	if !out.valid(limits) || publish(archiveDir, frozenFile, out) != nil ||
		syncDirectory(filepath.Dir(archiveDir)) != nil {
		return FrozenInventory{}, ErrUncertain
	}
	complete = true
	return out, nil
}

// Iteration is confined to an offline, engine-consistent snapshot. The
// authority and role are part of every indexed key. Count and byte limits
// are checked before any per-entry bookkeeping or export.
func (s *Store) inventory(ctx context.Context, tx transaction, l RecoveryLimits, dst io.Writer) (FrozenInventory, error) {
	f := FrozenInventory{Config: s.config}
	if checkLiveMode(tx, s.config, false) != nil {
		return FrozenInventory{}, ErrStore
	}
	var err error
	f.Revision, _, err = s.active(tx)
	if err != nil {
		return FrozenInventory{}, err
	}
	idx := s.config.index
	f.Domains, err = read[[]uuid.UUID](tx, idx("effect-domains"))
	if err == ErrMissing {
		f.Domains = []uuid.UUID{s.config.Site.Domain}
	} else if err != nil || !slices.Contains(f.Domains, s.config.Site.Domain) || len(f.Domains) > MaxPlanIssuers {
		return FrozenInventory{}, ErrStore
	}
	for i, id := range f.Domains {
		if !validID(id) || i > 0 && bytes.Compare(f.Domains[i-1][:], id[:]) >= 0 {
			return FrozenInventory{}, ErrStore
		}
	}
	remaining := l.MaxBytes
	// Compare every non-publication fact across independently sealed
	// snapshots. A lost issuance, decision, key block or policy change
	// requires the operator to supply the newer image, never a counter bump.
	var publicationKeys [][]byte
	for _, name := range []string{"crl-head", "crl-change", "crl-reservation", "crl-authorization",
		"crl-provider", "crl-proof", "list-size", "list-part", "crl-hold", "crl-hold-actor",
		"crl-recovery", "crl-recovery-actor"} {
		publicationKeys = append(publicationKeys, idx(name))
	}
	facts := sha256.New()
	digest := sha256.New()
	w := io.MultiWriter(digest, dst)
	var prev []byte
	var bindings, decisions, compromises uint64
	var receipts, reservations, expectedReceipts, expectedReservations uint64
	err = tx.walk(func(k, v []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		cost := int64(8 + len(k) + len(v))
		if len(k) == 0 || len(k) > maxIndexKey || len(v) > maxRecord || v == nil ||
			remaining < cost || f.Rows >= l.MaxRows || bytes.Compare(k, prev) <= 0 {
			return ErrStore
		}
		remaining -= cost
		f.Rows++
		prev = bytes.Clone(k)
		var lengths [8]byte
		binary.BigEndian.PutUint32(lengths[:4], uint32(len(k)))
		binary.BigEndian.PutUint32(lengths[4:], uint32(len(v)))
		isPublication := slices.ContainsFunc(publicationKeys, func(prefix []byte) bool { return bytes.HasPrefix(k, prefix) })
		for _, part := range [][]byte{lengths[:], k, v} {
			if !isPublication {
				facts.Write(part)
			}
			if _, err := w.Write(part); err != nil {
				return ErrStore
			}
		}
		switch {
		case bytes.HasPrefix(k, idx("crl-head")):
			fields, err := decode(k, 4)
			if err != nil || len(fields[3]) != sha256.Size || len(f.Scopes) >= l.MaxScopes {
				return ErrStore
			}
			ref := Digest(fields[3])
			scope, err := s.frozenScope(ctx, tx, ref, l)
			if err != nil {
				return err
			}
			f.Scopes = append(f.Scopes, scope)
		case bytes.HasPrefix(k, idx("crl-owner")):
			fields, err := decode(k, 4)
			if err != nil || len(fields[3]) != 16 {
				return ErrStore
			}
			id := uuid.UUID(fields[3])
			ref, err := read[Digest](tx, k)
			if err != nil {
				return ErrStore
			}
			h, err := s.crlHead(tx, ref)
			if err != nil || !s.scopeMember(tx, h, id) {
				return ErrStore
			}
			if h.Policy.Owner.Generation == id {
				bindings++
			}
		case bytes.HasPrefix(k, idx("crl-decision")):
			decisions++
		case bytes.HasPrefix(k, idx("compromise")):
			compromises++
		case bytes.HasPrefix(k, idx("receipt")):
			receipts++
		case bytes.HasPrefix(k, idx("obligations")):
			fields, err := decode(k, 4)
			if err != nil || len(fields[3]) != 16 {
				return ErrStore
			}
			o, err := s.obligations(tx, uuid.UUID(fields[3]))
			if err != nil || o.Reserved > uint64(l.MaxRows) {
				return ErrStore
			}
			expectedReceipts += o.Fulfilled
			expectedReservations += o.Reserved
		case bytes.HasPrefix(k, idx("reservation")):
			reservations++
			fields, err := decode(k, 4)
			if err != nil || len(fields[3]) != 16 {
				return ErrStore
			}
			if err := s.inspectFrozenOperation(tx, uuid.UUID(fields[3]), &f, l); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return FrozenInventory{}, err
	}
	if bindings != uint64(len(f.Scopes)) || receipts != expectedReceipts || reservations != expectedReservations {
		return FrozenInventory{}, ErrStore
	}
	for _, scope := range f.Scopes {
		if scope.Sequence > decisions {
			return FrozenInventory{}, ErrStore
		}
		decisions -= scope.Sequence
	}
	if decisions != 0 {
		return FrozenInventory{}, ErrStore
	}
	f.Blocks, err = read[uint64](tx, idx("compromise-version"))
	if err != nil && err != ErrMissing || f.Blocks != compromises {
		return FrozenInventory{}, ErrStore
	}
	blocks := sha256.New()
	for n := uint64(1); n <= f.Blocks; n++ {
		if err := ctx.Err(); err != nil {
			return FrozenInventory{}, err
		}
		ref, err := read[CompromiseRef](tx, idx("compromise-sequence", number(n)))
		if err != nil {
			return FrozenInventory{}, ErrStore
		}
		record, err := s.compromise(tx, ref)
		if err != nil || record.Version != n {
			return FrozenInventory{}, ErrStore
		}
		d := publicHash(record)
		if !present(d) {
			return FrozenInventory{}, ErrStore
		}
		blocks.Write(d[:])
	}
	f.BlockHistory = Digest(blocks.Sum(nil))
	f.Ledger = Digest(digest.Sum(nil))
	f.AuthorityFacts = Digest(facts.Sum(nil))
	return f, nil
}

func (s *Store) inspectFrozenOperation(tx transaction, id uuid.UUID, f *FrozenInventory, l RecoveryLimits) error {
	v, err := s.reservation(tx, id)
	if err != nil {
		return ErrStore
	}
	link, err := read[uuid.UUID](tx, s.config.index("qualified", v.Request.Path.Generation[:], []byte(v.Request.Serial)))
	if err != nil || link != id {
		return ErrStore
	}
	if _, err := tx.get(s.config.index("effect", id[:])); err == ErrMissing {
		if _, err = s.result(tx, id); err == nil {
			// Historical imports and pre-guard receipts are terminal.
			return nil
		} else if err != ErrMissing || v.Historical {
			return ErrStore
		}
	} else if err != nil {
		return ErrStore
	}
	e, err := s.effect(tx, v)
	if err != nil {
		return err
	}
	if e.State == EffectIssued || e.State == EffectRejected {
		return nil
	}
	if len(f.Open) >= l.MaxOpen {
		return ErrStore
	}
	f.Open = append(f.Open, FrozenOperation{ID: id, State: e.State, Commitment: e.Commitment, Version: e.Version})
	return nil
}

func (s *Store) frozenScope(ctx context.Context, tx transaction, ref Digest, l RecoveryLimits) (FrozenScope, error) {
	h, err := s.crlHead(tx, ref)
	if err != nil || h.Sequence > uint64(l.MaxRows) {
		return FrozenScope{}, ErrStore
	}
	if _, err = s.chain(tx, h.Policy.Owner); err != nil {
		return FrozenScope{}, ErrStore
	}
	f := FrozenScope{CRLCheckpoint: h.CRLCheckpoint, Owner: h.Policy.Owner, Term: h.Term, Phase: h.Phase, Staged: h.Staged}
	if h.Pending != nil {
		f.Pending = publicHash(*h.Pending)
	}
	var previous Digest
	for n := uint64(1); n <= h.Sequence; n++ {
		if err := ctx.Err(); err != nil {
			return FrozenScope{}, err
		}
		link, err := read[crlDecisionLink](tx, s.config.index("crl-sequence", ref[:], number(n)))
		if err != nil {
			return FrozenScope{}, ErrStore
		}
		d, err := s.crlDecision(tx, link.Issuance)
		if err != nil || !link.matches(d) || d.Previous != previous || d.Sequence != n || d.Scope != ref ||
			!s.scopeMember(tx, h, d.Generation) {
			return FrozenScope{}, ErrStore
		}
		previous = link.Decision
	}
	if previous != h.Decisions {
		return FrozenScope{}, ErrStore
	}
	for _, fp := range []Digest{h.Staged, h.Published.Fingerprint} {
		if present(fp) {
			if _, err := s.loadList(tx, fp); err != nil {
				return FrozenScope{}, ErrStore
			}
		}
	}
	return f, nil
}
