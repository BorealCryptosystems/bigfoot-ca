// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// Ordinary Open has to see the terminal in-engine receipt as well as the
// public startup files. Copying the latter cannot lift a recovery hold.
func checkLiveMode(tx transaction, c Config, importing bool) error {
	if err := checkMode(tx, c, importing); err != nil {
		return err
	}
	if c.Epoch == 1 {
		return nil
	}
	id, err := read[uuid.UUID](tx, c.index("restored-epoch", number(c.Epoch)))
	if err != nil || !validID(id) {
		return ErrStore
	}
	state, err := read[Restoration](tx, c.index("restoration", id[:]))
	if err != nil || state.Attempt != id || state.Phase != Restored || state.Config != c ||
		!present(state.Proof) || !present(state.Inventory) || !state.hasApproval(tx) {
		return ErrStore
	}
	return nil
}

func checkLiveFiles(tx transaction, dir string, c Config, importing bool) error {
	if err := checkLiveMode(tx, c, importing); err != nil {
		return err
	}
	if c.Epoch == 1 {
		return nil
	}
	intent, err := metadata[restoreIntent](dir, restoreIntentFile)
	if err != nil {
		return ErrStore
	}
	current, err := restoreStatus(tx, intent)
	if err != nil || current.Config != c || current.Phase != Restored {
		return ErrStore
	}
	return nil
}

func checkRestoreFiles(dir string, c Config) error {
	if c.Epoch == 1 {
		if _, err := os.Lstat(filepath.Join(dir, restoreIntentFile)); !errors.Is(err, os.ErrNotExist) {
			return ErrStore
		}
		return nil
	}
	i, err := metadata[restoreIntent](dir, restoreIntentFile)
	if err != nil || !validID(i.Attempt) || !present(i.Inventory) || i.Config.Site != c.Site ||
		i.Config.Epoch+1 != c.Epoch || matches(dir, restoreInstalledFile, i.Config) != nil {
		return ErrStore
	}
	return nil
}

func recoveryOwner(dir string, attempt uuid.UUID) (*Store, restoreIntent, FrozenInventory, error) {
	var none FrozenInventory
	i, err := restoreIntentAt(dir, attempt)
	if err != nil || matches(dir, restoreInstalledFile, i.Config) != nil {
		return nil, i, none, ErrInvalid
	}
	owner, err := acquire(dir, i.Config.Site)
	if err != nil {
		return nil, i, none, err
	}
	f, err := metadata[FrozenInventory](dir, frozenFile)
	if err != nil || f.Config != i.Config || !f.valid(i.Limits) || f.Digest() != i.Inventory {
		owner.Close()
		return nil, i, none, ErrStore
	}
	s, err := openRestoring(dir, i, owner)
	if err != nil {
		owner.Close()
	}
	return s, i, f, err
}

// ResumeRestore verifies a complete, independently authenticated freeze
// before consuming a single new epoch. The trusted offline caller verifies
// original isolation and authority to recover before supplying the proof.
// If non-publication facts have changed, install the complete newer image.
// An identical retry only returns the previously persisted configuration.
func ResumeRestore(ctx context.Context, dir string, p RestoreProof, limits RecoveryLimits) (out Config, err error) {
	if err := recoveryContext(ctx); err != nil {
		return Config{}, err
	}
	if !limits.valid() {
		return Config{}, ErrInvalid
	}
	s, i, f, err := recoveryOwner(dir, p.Attempt)
	if err != nil {
		return Config{}, err
	}
	defer func() {
		if s.Close() != nil {
			out = Config{}
			err = ErrUncertain
		}
	}()
	if limits != i.Limits {
		return Config{}, ErrConflict
	}
	approval, err := p.approval(f, limits)
	if err != nil {
		return Config{}, err
	}
	hash := publicHash(approval)
	if !present(hash) {
		return Config{}, ErrInvalid
	}
	if s.recovery.Phase != RestoreSuspended {
		if hash != s.recovery.Proof {
			return Config{}, ErrConflict
		}
		return s.config, nil
	}
	next := f.Config
	next.Epoch++
	if !next.valid() {
		return Config{}, ErrConflict
	}
	// This internal view never escapes and shares the exclusive owner.
	view := &Store{owner: s.owner, config: s.config, db: s.db, now: s.now}
	var actual FrozenInventory
	err = s.db.view(func(tx transaction) error {
		actual, err = view.inventory(ctx, tx, limits, io.Discard)
		return err
	})
	if err != nil {
		return Config{}, err
	}
	actual.Ancillary, err = copyAncillary(ctx, dir, "", s.config.Site.Engine, limits)
	if err != nil || actual.Digest() != i.Inventory {
		return Config{}, ErrStore
	}
	if err = view.verifyHistory(ctx, p); err != nil {
		return Config{}, err
	}
	state := Restoration{Attempt: p.Attempt, Inventory: i.Inventory, Config: next, Phase: RestoreRepublishing, Proof: hash}
	var validation error
	err = s.db.update(func(tx transaction) error {
		validation = s.advanceRestore(ctx, tx, i, p, state, approval)
		return validation
	})
	if validation != nil {
		return Config{}, validation
	}
	if err != nil {
		return Config{}, ErrUncertain
	}
	return next, nil
}

func (s *Store) advanceRestore(ctx context.Context, tx transaction, i restoreIntent, p RestoreProof, state Restoration, a restoreApproval) error {
	current, err := restoreStatus(tx, i)
	if err != nil || current != i.suspended() {
		return ErrConflict
	}
	idx := s.config.index
	if err = insert(tx, idx("restore-approval", i.Attempt[:]), a); err != nil {
		return err
	}
	if err = insert(tx, idx("restore-final", i.Attempt[:]), p.Final); err != nil {
		return err
	}
	if err = insert(tx, idx("restored-epoch", number(state.Config.Epoch)), i.Attempt); err != nil {
		return err
	}
	if err = insert(tx, idx("restoration", i.Attempt[:]), state); err != nil {
		return err
	}
	if _, err := tx.get(idx("effect-domains")); err == ErrMissing {
		if err = insert(tx, idx("effect-domains"), p.Final.Domains); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for _, op := range p.Final.Open {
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
		if err != nil || e.State != EffectReserved {
			return ErrConflict
		}
		// No dispatch can precede a durable commitment. Consume this
		// reservation as rejected, leaving every serial index intact.
		e.Plan = intent{ID: v.ID, Domain: s.config.Site.Domain, Request: publicHash(v), Authorization: state.Proof}
		e.Commitment = publicHash(e.Plan)
		e.Recovery = state.Proof
		e.At = a.At
		if err = s.rejectEffect(tx, e, v); err != nil {
			return err
		}
	}
	_, proposal, err := s.active(tx)
	if err != nil {
		return err
	}
	for _, bound := range p.Final.Scopes {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := s.crlHead(tx, bound.Scope)
		if err != nil {
			return err
		}
		if proposal.issuer(h.Policy.Owner.Generation).State == decision.Retired {
			if h.CRLCheckpoint != bound.CRLCheckpoint || h.Term != bound.Term {
				return ErrConflict
			}
			if err = s.checkClosure(tx, h.Policy.Owner.Generation, h.Scope, a.At); err != nil {
				return err
			}
			continue
		}
		h.Term = bound.Term + 1
		h.Reserved = bound.Reserved
		h.Pending = nil
		h.Staged = Digest{}
		h.Phase = CRLRepublishing
		h.Recovery = i.Attempt
		if err = s.updateCRL(tx, h); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return write(tx, encode([]byte("site")), state.Config)
}

// FinishRestore requires a new guarded publication with exact readback
// for every live scope, and resolution or conservative isolation of every
// uncertain effect. at is the trusted offline verification time (UTC).
// A crash between the in-engine transition and startup file publication
// can be retried with the same attempt without repeating any effect.
func FinishRestore(ctx context.Context, dir string, c Config, attempt uuid.UUID, at time.Time) (err error) {
	if err := recoveryContext(ctx); err != nil {
		return err
	}
	if !c.valid() || at.IsZero() {
		return ErrInvalid
	}
	s, i, f, err := recoveryOwner(dir, attempt)
	if err != nil {
		return err
	}
	defer func() {
		if s.Close() != nil {
			err = ErrUncertain
		}
	}()
	if s.config != c || s.recovery.Phase == RestoreSuspended {
		return ErrConflict
	}
	if s.recovery.Phase != Restored {
		aux, err := copyAncillary(ctx, dir, "", c.Site.Engine, i.Limits)
		if err != nil || aux != f.Ancillary {
			return ErrStore
		}
		for _, scope := range f.Scopes {
			if err := ctx.Err(); err != nil {
				return err
			}
			state, err := s.IssuerState(scope.Owner.Generation)
			if err != nil {
				return err
			}
			if state != decision.Retired {
				if _, err = s.PublishedCRL(scope.Scope, at); err != nil {
					return err
				}
			}
		}
		if err = s.runPublication(func(tx transaction) error { return s.sealRestored(ctx, tx, f, at.UTC()) }); err != nil {
			return err
		}
	}
	if err = s.db.view(func(tx transaction) error { return checkLiveMode(tx, c, false) }); err != nil {
		return err
	}
	for _, name := range []string{bindingFile, sealedFile, configFile} {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = sameOrPublish(dir, name, c); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) sealRestored(ctx context.Context, tx transaction, f FrozenInventory, at time.Time) error {
	state := *s.recovery
	idx := s.config.index
	a, err := read[restoreApproval](tx, idx("restore-approval", state.Attempt[:]))
	if err != nil || publicHash(a) != state.Proof || at.Before(a.At) {
		return ErrConflict
	}
	rev, proposal, err := s.active(tx)
	if err != nil || rev != f.Revision {
		return ErrConflict
	}
	for _, op := range f.Open {
		if err = ctx.Err(); err != nil {
			return err
		}
		v, err := s.reservation(tx, op.ID)
		if err != nil {
			return err
		}
		e, err := s.effect(tx, v)
		if err != nil || op.State != EffectReserved && e.Commitment != op.Commitment {
			return ErrStore
		}
		switch e.State {
		case EffectIsolated:
			d, err := s.crlDecision(tx, v.ID)
			if err != nil || !d.Conservatory || d.Scope != v.Request.Publication {
				return ErrConflict
			}
			if err = s.checkPublicationEvidence(tx, d.Scope, at); err != nil {
				return err
			}
		case EffectIssued, EffectRejected:
		default:
			return ErrUncertain
		}
	}
	final, err := read[FrozenInventory](tx, idx("restore-final", state.Attempt[:]))
	if err != nil || final.Digest() != a.FinalSeal || len(final.Scopes) != len(f.Scopes) {
		return ErrStore
	}
	for n, scope := range f.Scopes {
		if err := ctx.Err(); err != nil {
			return err
		}
		ref := scope.Scope
		bound := final.Scopes[n]
		if bound.Scope != ref || bound.Owner != scope.Owner {
			return ErrStore
		}
		if proposal.issuer(scope.Owner.Generation).State == decision.Retired {
			if err = s.checkClosure(tx, scope.Owner.Generation, ref, at); err != nil {
				return err
			}
			continue
		}
		h, err := s.crlHead(tx, ref)
		if err != nil || h.Term <= bound.Term || !crlLess(bound.Reserved, h.Published.Number) {
			return ErrConflict
		}
		if err = s.checkPublicationEvidence(tx, ref, at); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	state.Phase = Restored
	if err = insert(tx, idx("restore-finished", state.Attempt[:]), at); err != nil {
		return err
	}
	return write(tx, idx("restoration", state.Attempt[:]), state)
}
