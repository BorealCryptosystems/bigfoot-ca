// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"context"
	"errors"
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
