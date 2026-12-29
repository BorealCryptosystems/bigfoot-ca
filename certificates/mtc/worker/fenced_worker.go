// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// FencedCheckpointStore is implemented by the authority's SQL checkpoint
// writer. LatestConfirmed is read-only; Confirm verifies all six effect
// results and persists one exact published candidate with owner fencing.
type FencedCheckpointStore interface {
	LatestConfirmed(context.Context) (checkpoint.State, bool, error)
	AssertNoActiveEffect(context.Context) error
	Confirm(context.Context, ledger.Prepared) error
}

type fencedWorker struct {
	guard      transport.GuardClient
	mirror     transport.MirrorClient
	effects    effect.Claimer
	remote     *ClaimedCheckpointEffects
	store      FencedCheckpointStore
	maxPayload int
	verified   checkpoint.State
}

func nilFencedDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

// NewFenced requires every mutating domain to expose its fenced protocol and
// an authority SQL checkpoint store. It does not contact peers, claim an
// effect or perform a checkpoint during construction. An optional owner mutex
// shares the existing exclusion across borrowed workers of the same family;
// callers must not hold it when invoking worker methods. With no mutex, the
// worker owns its exclusion locally. More than one mutex is rejected.
func NewFenced(journal Log, view SigningView,
	guardClient transport.GuardClient, mirrorClient transport.MirrorClient,
	caPublic, mirrorPublic *mldsa.PublicKey,
	effects effect.Claimer, store FencedCheckpointStore,
	caName, mirrorName string, maxBatch, maxPayload int,
	serialization ...*sync.Mutex,
) (*Worker, error) {
	if len(serialization) > 1 {
		return nil, ErrDivergent
	}
	var ownerMu *sync.Mutex
	if len(serialization) == 1 {
		ownerMu = serialization[0]
	}
	if nilFencedDependency(journal) || !journal.FencedCheckpointsReady() ||
		nilFencedDependency(view) || nilFencedDependency(effects) ||
		nilFencedDependency(store) ||
		guardClient.RPC == nil || mirrorClient.RPC == nil ||
		caPublic == nil || mirrorPublic == nil ||
		mirrorClient.PublicKey == nil ||
		!bytes.Equal(view.FencedPublicKeyBytes(), caPublic.Bytes()) ||
		!bytes.Equal(mirrorClient.PublicKey.Bytes(), mirrorPublic.Bytes()) ||
		maxBatch <= 0 || maxPayload <= 0 ||
		caName == "" || mirrorName == "" || caName == mirrorName {
		return nil, ErrDivergent
	}
	if effects.Generation() == 0 {
		return nil, ErrDivergent
	}
	remote, err := NewClaimedCheckpointEffects(guardClient, mirrorClient,
		effects, caPublic, caName, mirrorName, maxBatch, maxPayload)
	if err != nil || !journal.BindWorker() {
		return nil, ErrDivergent
	}
	return &Worker{
		ownerMu: ownerMu,
		journal: journal, view: view, guard: guardClient,
		mirror: mirrorClient, caPublic: caPublic,
		mirrorPublic: mirrorPublic, maxBatch: maxBatch, now: time.Now,
		fenced: &fencedWorker{
			guard: guardClient, mirror: mirrorClient, effects: effects,
			remote: remote, store: store, maxPayload: maxPayload,
		},
	}, nil
}

type fencedReadback struct {
	published    checkpoint.State
	pending      ledger.Prepared
	hasPending   bool
	latest       guard.Reservation
	hasGuard     bool
	confirm      ledger.Prepared
	needsConfirm bool
}

// WithFencedPublication serializes issuer effects and public checkpoint
// publication with quiescent checks. The callback must not call Worker
// methods. This process-local mutex neither grants SQL ownership nor keeps a
// SQL transaction open while waiting for either signer.
func (w *Worker) WithFencedPublication(ctx context.Context, publish func() error) error {
	if w == nil || w.fenced == nil || ctx == nil || publish == nil {
		return ErrDivergent
	}
	lock := w.checkpointMutex()
	lock.Lock()
	defer lock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return publish()
}

// ReconcileFenced reads all domains without creating an effect. It permits
// only a single fully described, already published checkpoint to await its
// SQL confirmation. The caller must resolve that state before opening
// issuance; a missing or divergent proof is never treated as readiness.
func (w *Worker) ReconcileFenced(ctx context.Context) (bool, error) {
	if w == nil || w.fenced == nil || ctx == nil || ctx.Err() != nil {
		return false, ErrDivergent
	}
	lock := w.checkpointMutex()
	lock.Lock()
	defer lock.Unlock()
	state, err := w.readFenced(ctx)
	if err != nil {
		return false, err
	}
	return !state.needsConfirm && !state.hasPending, nil
}

func (w *Worker) readFenced(ctx context.Context) (fencedReadback, error) {
	f := w.fenced
	published, err := w.journal.Published()
	if err != nil {
		return fencedReadback{}, err
	}
	root, err := w.journal.RootAt(published.Size)
	if err != nil || root != published.Root {
		return fencedReadback{}, ErrDivergent
	}
	pending, hasPending, err := w.journal.Pending()
	if err != nil {
		return fencedReadback{}, err
	}
	viewState, viewPending, err := w.view.State()
	if err != nil || viewPending {
		return fencedReadback{}, errors.Join(err, effect.ErrUnresolved)
	}
	mirrorState, err := f.mirror.StateFenced(ctx)
	if err != nil {
		return fencedReadback{}, err
	}
	latest, hasGuard, err := f.guard.LatestFenced(ctx)
	if err != nil {
		return fencedReadback{}, err
	}
	if hasGuard {
		id, idErr := latest.Candidate.ID()
		if idErr != nil || latest.ID != id {
			return fencedReadback{}, ErrDivergent
		}
	}
	confirmed, hasConfirmed, err := f.store.LatestConfirmed(ctx)
	if err != nil {
		return fencedReadback{}, err
	}
	result := fencedReadback{
		published: published, pending: pending, hasPending: hasPending,
		latest: latest, hasGuard: hasGuard,
	}
	if hasPending {
		candidate := pending.Candidate
		root, err := w.journal.RootAt(candidate.Size)
		if err != nil || root != candidate.Root {
			return fencedReadback{}, ErrDivergent
		}
		id, err := candidate.ID()
		if err != nil || pending.ID != id ||
			candidate.PreviousSize != published.Size ||
			candidate.PreviousRoot != published.Root ||
			published.Size == 0 && hasConfirmed ||
			published.Size > 0 && (!hasConfirmed ||
				!sameState(confirmed, published)) ||
			viewState != published && viewState != candidate.State ||
			mirrorState != published && mirrorState != candidate.State ||
			mirrorState == candidate.State && viewState != candidate.State ||
			viewState == candidate.State &&
				(!hasGuard || latest.Candidate != candidate) ||
			hasGuard && latest.Candidate.State != published &&
				latest.Candidate != candidate ||
			hasGuard && latest.Candidate.State == published &&
				(!latest.Confirmed || latest.Candidate.Size != published.Size) ||
			hasGuard && latest.Candidate == candidate &&
				latest.ID != pending.ID ||
			hasGuard && latest.Candidate == candidate &&
				latest.Confirmed && mirrorState != candidate.State {
			return fencedReadback{}, ErrDivergent
		}
		if viewState == candidate.State {
			if _, err := w.view.FencedSignature(pending.ID,
				candidate); err != nil {
				return fencedReadback{}, ErrDivergent
			}
		}
		if mirrorState == candidate.State {
			state, _, found, err := f.mirror.LatestSignatureFenced(ctx)
			if err != nil || !found || state != candidate.State {
				return fencedReadback{}, ErrDivergent
			}
		}
		if mirrorState == published && published.Size > 0 {
			state, _, found, err := f.mirror.LatestSignatureFenced(ctx)
			if err != nil || !found || state != published {
				return fencedReadback{}, ErrDivergent
			}
		}
		if published.Size > 0 && viewState == published {
			state, _, found, err := w.view.LatestSignature()
			if err != nil || !found || state != published {
				return fencedReadback{}, ErrDivergent
			}
		}
		return result, nil
	}
	if viewState != published || mirrorState != published ||
		published.Size == 0 && hasGuard ||
		published.Size > 0 && (!hasGuard || !latest.Confirmed ||
			latest.Candidate.State != published) {
		return fencedReadback{}, ErrDivergent
	}
	if published.Size > 0 {
		id, idErr := latest.Candidate.ID()
		if idErr != nil || latest.ID != id {
			return fencedReadback{}, ErrDivergent
		}
		if _, err := w.view.FencedSignature(latest.ID,
			latest.Candidate); err != nil {
			return fencedReadback{}, ErrDivergent
		}
		state, _, found, err := f.mirror.LatestSignatureFenced(ctx)
		if err != nil || !found || state != published {
			return fencedReadback{}, ErrDivergent
		}
	}
	if published.Size == 0 {
		if hasConfirmed {
			return fencedReadback{}, ErrDivergent
		}
		if err := f.store.AssertNoActiveEffect(ctx); err != nil {
			return fencedReadback{}, err
		}
		return result, nil
	}
	if hasConfirmed && confirmed == published {
		if err := f.store.AssertNoActiveEffect(ctx); err != nil {
			return fencedReadback{}, err
		}
		if f.verified != published {
			result.confirm = ledger.Prepared{
				ID: latest.ID, Candidate: latest.Candidate,
			}
			result.needsConfirm = true
		}
		return result, nil
	}
	// Only the immediately preceding confirmed tree can be repaired by
	// confirming the already published, independently agreed candidate.
	if hasConfirmed && (confirmed.Size != latest.Candidate.PreviousSize ||
		confirmed.Root != latest.Candidate.PreviousRoot) ||
		!hasConfirmed && latest.Candidate.PreviousSize != 0 {
		return fencedReadback{}, ErrDivergent
	}
	result.confirm = ledger.Prepared{ID: latest.ID,
		Candidate: latest.Candidate}
	result.needsConfirm = true
	return result, nil
}

// StepFenced reconciles first and then performs at most one claimed
// checkpoint. It is unavailable while the supervised Run loop owns Worker.
func (w *Worker) StepFenced(ctx context.Context) (bool, error) {
	if w == nil || w.fenced == nil || w.running.Load() {
		return false, ErrDivergent
	}
	return w.stepFenced(ctx)
}

func (w *Worker) stepFenced(ctx context.Context) (bool, error) {
	if w == nil || w.fenced == nil || ctx == nil || ctx.Err() != nil {
		return false, ErrDivergent
	}
	lock := w.checkpointMutex()
	lock.Lock()
	defer lock.Unlock()
	f := w.fenced
	state, err := w.readFenced(ctx)
	if err != nil {
		return false, fmt.Errorf("read fenced checkpoint state: %w", err)
	}
	if state.needsConfirm {
		if err := f.store.Confirm(ctx, state.confirm); err != nil {
			return false, fmt.Errorf("reconcile authority checkpoint: %w", err)
		}
		confirmed, found, err := f.store.LatestConfirmed(ctx)
		if err != nil || !found || confirmed != state.published {
			return false, errors.Join(err, effect.ErrUnresolved)
		}
		f.verified = state.published
		return false, nil
	}
	if state.hasPending && state.hasGuard &&
		state.latest.Candidate.State != state.published &&
		state.latest.Candidate != state.pending.Candidate {
		return false, ErrDivergent
	}
	prepared, found, _, err := w.journal.PrepareFenced(f.effects,
		uint64(w.maxBatch))
	if err != nil {
		return false, fmt.Errorf("prepare journal checkpoint: %w", err)
	}
	if !found {
		return false, nil
	}
	candidate := prepared.Candidate
	root, err := w.journal.RootAt(candidate.Size)
	if err != nil || root != candidate.Root {
		return false, ErrDivergent
	}
	proof, err := w.journal.ConsistencyProof(candidate.PreviousSize,
		candidate.Size)
	if err != nil {
		return false, err
	}
	if _, _, err := f.remote.ReserveGuard(ctx, prepared.ID,
		candidate, proof); err != nil {
		return false, fmt.Errorf("reserve Guard checkpoint: %w", err)
	}
	var timestamp uint64
	if signature, err := w.view.FencedSignature(prepared.ID,
		candidate); err == nil {
		timestamp = signature.Timestamp
	} else {
		now := w.now().Unix()
		if now <= 0 {
			return false, ErrDivergent
		}
		timestamp = uint64(now)
	}
	caSignature, _, err := w.view.SignCheckpointFenced(ctx,
		f.effects, prepared.ID, candidate, proof, timestamp)
	if err != nil {
		return false, fmt.Errorf("sign CA checkpoint: %w", err)
	}
	records, err := w.journal.MirrorRecordsBounded(
		candidate.PreviousSize, candidate.Size, w.maxBatch, int64(f.maxPayload))
	if err != nil {
		return false, fmt.Errorf("read journal checkpoint records: %w", err)
	}
	mirrorSignature, _, err := f.remote.ApplyMirror(ctx, candidate,
		records, proof, caSignature)
	if err != nil {
		return false, fmt.Errorf("apply Mirror checkpoint: %w", err)
	}
	reservation, _, err := f.remote.ConfirmGuard(ctx,
		prepared.ID, candidate)
	if err != nil {
		return false, fmt.Errorf("confirm Guard checkpoint: %w", err)
	}
	if _, err := w.journal.PublishFenced(f.effects, prepared,
		reservation, caSignature, mirrorSignature,
		w.caPublic, w.mirrorPublic); err != nil {
		return false, fmt.Errorf("publish journal checkpoint: %w", err)
	}
	if err := f.store.Confirm(ctx, prepared); err != nil {
		return false, fmt.Errorf("confirm authority checkpoint: %w", err)
	}
	confirmed, exists, err := f.store.LatestConfirmed(ctx)
	if err != nil || !exists || confirmed != candidate.State {
		return false, errors.Join(err, effect.ErrUnresolved)
	}
	f.verified = candidate.State
	return true, nil
}

// Family wrappers share the existing owner's process-local exclusion. No
// lease, database record, goroutine or cross-process coordination is added.
func (w *Worker) checkpointMutex() *sync.Mutex {
	if w.ownerMu != nil {
		return w.ownerMu
	}
	return &w.mu
}
