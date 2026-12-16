// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"sync"
	"testing"
)

func TestSLHProofValidationGateConcurrentInitialization(t *testing.T) {
	const capacity = 4
	const workers = 32
	gate := &slhProofValidationGate{}
	start := make(chan struct{})
	releaseAll := make(chan struct{})
	results := make(chan error, workers)
	var workersDone sync.WaitGroup
	var releaseOnce sync.Once
	for i := 0; i < workers; i++ {
		workersDone.Add(1)
		go func() {
			defer workersDone.Done()
			<-start
			release, err := gate.acquire(context.Background(), capacity)
			results <- err
			if err == nil {
				<-releaseAll
				release()
			}
		}()
	}
	defer func() {
		releaseOnce.Do(func() { close(releaseAll) })
		workersDone.Wait()
	}()
	close(start)
	accepted := 0
	refused := 0
	for i := 0; i < workers; i++ {
		err := <-results
		switch {
		case err == nil:
			accepted++
		case slhProofGateUnavailable(err):
			refused++
		default:
			t.Fatalf("unexpected gate error: %v", err)
		}
	}
	if accepted != capacity || refused != workers-capacity ||
		cap(gate.slots) != capacity || len(gate.slots) != capacity {
		t.Fatalf("gate accepted=%d refused=%d capacity=%d occupied=%d",
			accepted, refused, cap(gate.slots), len(gate.slots))
	}
	releaseOnce.Do(func() { close(releaseAll) })
	workersDone.Wait()
	if len(gate.slots) != 0 {
		t.Fatalf("gate retained %d places after release", len(gate.slots))
	}
	release, err := gate.acquire(context.Background(), capacity)
	if err != nil {
		t.Fatalf("gate cannot be reused after parallel release: %v", err)
	}
	release()
}
