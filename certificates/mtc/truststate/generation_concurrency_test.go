// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGenerationConservativeConcurrentAcquisition(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) { exerciseGenerationConcurrentAcquisition(t, openGenerationTestPair(t, driver)) })
	}
}

// Two real signed acquisitions reach their native update after capturing the
// same base. Only the rendezvous is instrumented; the store is never simulated.
func exerciseGenerationConcurrentAcquisition(t *testing.T, pair generationPair) {
	t.Helper()
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	landmark := f.document.Logs[0].Retained[0]
	f.document.Logs, f.document.Distribution = nil, "c2sp-private"
	observer := &observedGenerationDatabase{generationDatabase: pair.anchor.db}
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, observer, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := installUsageGeneration(t, store, f.document, nil, f.now)
	views := make([]*GenerationVerifier, 2)
	inputs := make([][]byte, 2)
	for i := range views {
		views[i], err = store.OpenVerifier(t.Context(), uint16(i+1), nil, f.now)
		if err != nil {
			t.Fatal(err)
		}
		inputs[i] = liveGenerationBytes(t, f, approval, landmark, f.signedEvidence(t, uint16(i+1), f.evidence.Root))
	}
	run := func(same bool) {
		var arrivals atomic.Int32
		ready := make(chan struct{})
		observer.beforeUpdate = func() {
			n := arrivals.Add(1)
			if n == 2 {
				close(ready)
			}
			if n <= 2 {
				select {
				case <-ready:
				case <-t.Context().Done():
				}
			}
		}
		var wg sync.WaitGroup
		results := make([]error, 2)
		for i := range results {
			wg.Go(func() {
				index := i
				if same {
					index = 0
				}
				_, results[i] = views[index].AcquireSubtree(t.Context(), inputs[index], time.Minute, 0, f.now)
			})
		}
		wg.Wait()
		observer.beforeUpdate = nil
		success := 0
		for _, err := range results {
			if err == nil {
				success++
				continue
			}
			if !errors.Is(err, ErrHeadConflict) || errors.Is(err, ErrPreparationStale) || errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("unclassified concurrent refusal", err)
			}
		}
		if success != 2 {
			t.Fatal("bounded retry did not preserve both acquisitions", results)
		}
		if _, err := store.ReadGeneration(t.Context(), f.now); err != nil {
			t.Fatal("concurrent acquisition tore pair", err)
		}
	}
	run(false)
	// Explicit setup of the next independent test, not a product retry.
	for i := range views {
		if _, err := views[i].AcquireSubtree(t.Context(), inputs[i], time.Minute, 0, f.now); err != nil {
			t.Fatal(err)
		}
	}
	run(true)
}
