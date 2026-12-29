// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package worker coordinates one supervised MTC checkpoint cycle per log.
// It refuses inconsistent domains instead of creating a replacement log.
package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrDivergent = errors.New("mtc worker: durable views diverge")

type Guard interface {
	Reserve(context.Context, [32]byte, checkpoint.Candidate, []merkle.Hash) (guard.Reservation, error)
	Lookup(context.Context, [32]byte) (guard.Reservation, bool, error)
	Latest(context.Context) (guard.Reservation, bool, error)
	Confirm(context.Context, [32]byte) error
}

type Mirror interface {
	State(context.Context) (checkpoint.State, error)
	Apply(context.Context, checkpoint.Candidate, []ledger.Record,
		[]merkle.Hash, cosign.Signature) (cosign.Signature, error)
	LatestSignature(context.Context) (checkpoint.State, cosign.Signature, bool, error)
}

type Worker struct {
	journal      Log
	view         SigningView
	guard        Guard
	mirror       Mirror
	caPublic     *mldsa.PublicKey
	mirrorPublic *mldsa.PublicKey
	maxBatch     int
	fenced       *fencedWorker
	now          func() time.Time
	mu           sync.Mutex
	ownerMu      *sync.Mutex
	running      atomic.Bool
}

func New(journal Log, view SigningView, guardClient Guard,
	mirrorClient Mirror, caPublic, mirrorPublic *mldsa.PublicKey,
	maxBatch int,
) (*Worker, error) {
	if nilFencedDependency(journal) || journal.FencedCheckpointsReady() ||
		nilFencedDependency(view) || nilFencedDependency(guardClient) ||
		nilFencedDependency(mirrorClient) ||
		caPublic == nil || mirrorPublic == nil ||
		bytes.Equal(caPublic.Bytes(), mirrorPublic.Bytes()) ||
		maxBatch <= 0 {
		return nil, ErrDivergent
	}
	if !journal.BindWorker() {
		return nil, ErrDivergent
	}
	return &Worker{
		journal: journal, view: view, guard: guardClient,
		mirror: mirrorClient, caPublic: caPublic, mirrorPublic: mirrorPublic,
		maxBatch: maxBatch, now: time.Now,
	}, nil
}

func sameState(a, b checkpoint.State) bool {
	return a.Origin == b.Origin && a.Size == b.Size && a.Root == b.Root
}

// Step reconciles persisted domains and completes at most one checkpoint.
// It never acknowledges an uncertain operation as a successful publication.
func (w *Worker) Step(ctx context.Context) (bool, error) {
	if w == nil || w.running.Load() {
		return false, ErrDivergent
	}
	if w.fenced != nil {
		return w.stepFenced(ctx)
	}
	return w.step(ctx)
}

func (w *Worker) step(ctx context.Context) (bool, error) {
	if w == nil || ctx.Err() != nil {
		return false, context.Canceled
	}
	lock := w.checkpointMutex()
	lock.Lock()
	defer lock.Unlock()
	published, err := w.journal.Published()
	if err != nil {
		return false, err
	}
	viewState, viewPending, err := w.view.State()
	if err != nil {
		return false, err
	}
	latest, hasGuard, err := w.guard.Latest(ctx)
	if err != nil {
		return false, err
	}
	prepared, hasPending, err := w.journal.Pending()
	if err != nil {
		return false, err
	}
	mirrorState, err := w.mirror.State(ctx)
	if err != nil {
		// A failed read on an idle, confirmed head must not kill CRL or
		// public refresh supervision. No mutation may run without the mirror.
		reader, canCheckHead := w.journal.(interface {
			State() (checkpoint.State, error)
		})
		if canCheckHead && !hasPending && !viewPending && published.Size != 0 && viewState == published &&
			hasGuard && latest.Confirmed && latest.Candidate.State == published && ctx.Err() == nil {
			head, readErr := reader.State()
			if readErr != nil {
				return false, readErr
			}
			if head == published {
				return false, errors.Join(errIdleMirror, err)
			}
		}
		return false, err
	}
	if !hasPending {
		if !sameState(viewState, published) || !sameState(mirrorState, published) ||
			(hasGuard && (!latest.Confirmed || !sameState(latest.Candidate.State, published))) ||
			(!hasGuard && published.Size != 0) {
			return false, ErrDivergent
		}
		prepared, hasPending, err = w.journal.Prepare(uint64(w.maxBatch))
		if err != nil || !hasPending {
			return false, err
		}
	}
	candidate := prepared.Candidate
	if candidate.PreviousSize != published.Size || candidate.PreviousRoot != published.Root ||
		(!sameState(viewState, published) && !sameState(viewState, candidate.State)) ||
		(!sameState(mirrorState, published) && !sameState(mirrorState, candidate.State)) {
		return false, ErrDivergent
	}
	root, err := w.journal.RootAt(candidate.Size)
	if err != nil || root != candidate.Root {
		return false, ErrDivergent
	}
	proof, err := w.journal.ConsistencyProof(published.Size, candidate.Size)
	if err != nil {
		return false, err
	}
	if hasGuard && latest.ID == prepared.ID {
		if latest.Candidate != candidate {
			return false, ErrDivergent
		}
	} else {
		if hasGuard && (!latest.Confirmed || !sameState(latest.Candidate.State, published)) ||
			!hasGuard && published.Size != 0 {
			return false, ErrDivergent
		}
		latest, err = w.guard.Reserve(ctx, prepared.ID, candidate, proof)
		if err != nil || latest.Candidate != candidate {
			return false, errOrDivergent(err)
		}
	}
	var caSignature cosign.Signature
	if sameState(viewState, published) {
		caSignature, err = w.view.SignCheckpoint(ctx, prepared.ID, candidate,
			proof, uint64(w.now().Unix()))
	} else {
		var state checkpoint.State
		var found bool
		state, caSignature, found, err = w.view.LatestSignature()
		if err == nil && (!found || !sameState(state, candidate.State)) {
			err = ErrDivergent
		}
	}
	if err != nil {
		return false, err
	}
	var mirrorSignature cosign.Signature
	if sameState(mirrorState, published) {
		records, readErr := w.journal.MirrorRecords(published.Size,
			candidate.Size, w.maxBatch)
		if readErr != nil {
			return false, readErr
		}
		mirrorSignature, err = w.mirror.Apply(ctx, candidate, records, proof, caSignature)
	} else {
		var state checkpoint.State
		var found bool
		state, mirrorSignature, found, err = w.mirror.LatestSignature(ctx)
		if err == nil && (!found || !sameState(state, candidate.State)) {
			err = ErrDivergent
		}
	}
	if err != nil {
		return false, err
	}
	if !latest.Confirmed {
		if err := w.guard.Confirm(ctx, prepared.ID); err != nil {
			return false, err
		}
		latest, _, err = w.guard.Lookup(ctx, prepared.ID)
		if err != nil || !latest.Confirmed {
			return false, errOrDivergent(err)
		}
	}
	if err := w.journal.Publish(prepared, latest, caSignature, mirrorSignature,
		w.caPublic, w.mirrorPublic); err != nil {
		return false, err
	}
	return true, nil
}

func errOrDivergent(err error) error {
	if err != nil {
		return err
	}
	return ErrDivergent
}

var errIdleMirror = errors.New("MTC mirror unavailable at idle checkpoint")

// IsIdleMirrorUnavailable reports an unavailable mirror read on an otherwise
// confirmed, idle head. A supervisor may keep waiting in this state without
// authorizing a mutation or treating the failed read as a publication.
func IsIdleMirrorUnavailable(err error) bool {
	return errors.Is(err, errIdleMirror)
}

// Run owns its timer and performs no detached work. The caller supervises
// this blocking method and cancels its context at CA shutdown. A persistent
// failure returns after maxRetries, except for idle mirror reads which
// remain supervised without authorizing any checkpoint or publication.
func (w *Worker) Run(ctx context.Context, interval time.Duration, maxRetries int) error {
	if w == nil || interval <= 0 || maxRetries < 0 {
		return ErrDivergent
	}
	if !w.running.CompareAndSwap(false, true) {
		return ErrDivergent
	}
	defer w.running.Store(false)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failures := 0
	mirrorOffline := false
	for {
		_, err := w.stepConfigured(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, errIdleMirror) {
				if !mirrorOffline {
					log.Print(errIdleMirror)
				}
				mirrorOffline = true
			} else {
				failures++
			}
			if failures > maxRetries {
				return fmt.Errorf("mtc worker blocked after %d failures: %w", failures, err)
			}
		} else {
			mirrorOffline = false
			failures = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (w *Worker) stepConfigured(ctx context.Context) (bool, error) {
	if w.fenced != nil {
		return w.stepFenced(ctx)
	}
	return w.step(ctx)
}
