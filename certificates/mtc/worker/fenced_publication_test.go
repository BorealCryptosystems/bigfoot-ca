// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"context"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"sync"
	"testing"
)

func TestFencedPublicationExcludesCheckpointReadback(t *testing.T) {
	w := &Worker{fenced: &fencedWorker{}}
	cause := errors.New("publication interrupted")
	err := w.WithFencedPublication(context.Background(), func() error {
		if w.mu.TryLock() {
			w.mu.Unlock()
			t.Fatal("checkpoint readback can overlap a public effect")
		}
		return cause
	})
	if !errors.Is(err, cause) || !w.mu.TryLock() {
		t.Fatal("publication did not preserve the failure and release the worker")
	}
	w.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := w.WithFencedPublication(ctx, func() error {
		t.Fatal("cancelled publication was authorized")
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled publication did not return its cancellation")
	}
}

// Exercise exclusion on the two real Worker wrappers, without substituting a
// journal or remote signer: this test covers only the local lock contract.
func TestFencedFamilyPublicationUsesOwnerExclusion(t *testing.T) {
	owner := new(sync.Mutex)
	first := &Worker{ownerMu: owner, fenced: &fencedWorker{}}
	second := &Worker{ownerMu: owner, fenced: &fencedWorker{}}
	cause := errors.New("publication interrupted")
	if err := first.WithFencedPublication(t.Context(), func() error {
		if second.checkpointMutex().TryLock() {
			second.checkpointMutex().Unlock()
			t.Fatal("another borrowed worker bypassed owner exclusion")
		}
		return cause
	}); !errors.Is(err, cause) {
		t.Fatal(err)
	}
	if !second.checkpointMutex().TryLock() {
		t.Fatal("owner exclusion was not released")
	}
	second.checkpointMutex().Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := second.WithFencedPublication(ctx, func() error {
		t.Fatal("cancelled effect was called")
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := NewFenced(nil, nil, transport.GuardClient{}, transport.MirrorClient{}, nil, nil, nil, nil, "", "", 0, 0, owner, owner); !errors.Is(err, ErrDivergent) {
		t.Fatal("ambiguous owner exclusion accepted")
	}
}
