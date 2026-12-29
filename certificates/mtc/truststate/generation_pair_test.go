// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"github.com/smallstep/nosql/database"
)

func openGenerationTestPair(t *testing.T, driver string) generationPair {
	t.Helper()
	pair := generationPair{
		configuration: openGenerationTestDomain(t, driver, generationConfiguration),
		anchor:        openGenerationTestDomain(t, driver, generationAnchor),
	}
	for _, d := range []generationDomain{pair.configuration, pair.anchor} {
		if err := d.db.CreateTable(generationTable); err != nil {
			t.Fatal(err)
		}
	}
	return pair
}

func initialGenerationPair(t *testing.T, pair generationPair) (capturedGenerationPair, generationSecurity, []byte) {
	t.Helper()
	before, err := pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := before.current(); !errors.Is(err, ErrGenerationUninitialized) {
		t.Fatal("empty domains exposed trust", err)
	}
	security := generationRecordFixture()
	security.Version = 1
	payload := []byte("internal storage test record, not a validated policy")
	security.Digest = sha256.Sum256(payload)
	if err := pair.publish(t.Context(), before, security, payload); err != nil {
		t.Fatal(err)
	}
	after, err := pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if current, err := after.current(); err != nil || !bytes.Equal(current.policy.Payload, payload) {
		t.Fatal("exact pair not available", err)
	}
	return after, security, payload
}

func TestGenerationPairInterruptedPublication(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			before, security, _ := initialGenerationPair(t, pair)
			payload := []byte("second internal record")
			security.Version = 2
			security.Digest = sha256.Sum256(payload)
			anchor, err := pair.anchor.encodeComplete(security, payload)
			if err != nil {
				t.Fatal(err)
			}
			// Persist only the first real transaction, as after interruption.
			if err := pair.anchor.publish(t.Context(), before.anchor, anchor); err != nil {
				t.Fatal(err)
			}
			interrupted, err := pair.capture(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := interrupted.current(); !errors.Is(err, ErrGenerationIncomplete) || !errors.Is(err, ErrGenerationPolicyMismatch) {
				t.Fatal("policy divergence lost", err)
			}
			again, err := pair.capture(t.Context())
			if err != nil || !equalGenerationRaw(again.configuration, before.configuration) || !equalGenerationRaw(again.anchor, anchor) {
				t.Fatal("inspection repaired the pair", err)
			}
			if err := pair.publish(t.Context(), interrupted, security, payload); err != nil {
				t.Fatal("explicit exact completion failed", err)
			}
			current, err := pair.capture(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := current.current(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := pair.publish(ctx, current, security, payload); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost", err)
			}
		})
	}
}

func TestGenerationPairConcurrentPreparation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			before, security, _ := initialGenerationPair(t, pair)
			start := make(chan struct{})
			results := make(chan error, 2)
			var wg sync.WaitGroup
			for _, payload := range [][]byte{[]byte("next policy A"), []byte("next policy B")} {
				wg.Add(1)
				go func(payload []byte) {
					defer wg.Done()
					candidate := security
					candidate.Version++
					candidate.Digest = sha256.Sum256(payload)
					<-start
					results <- pair.publish(t.Context(), before, candidate, payload)
				}(payload)
			}
			close(start)
			wg.Wait()
			close(results)
			passed, stale := 0, 0
			for err := range results {
				switch {
				case err == nil:
					passed++
				case errors.Is(err, ErrPreparationStale):
					stale++
				default:
					t.Fatal("unexpected concurrent result", err)
				}
			}
			if passed != 1 || stale != 1 {
				t.Fatalf("want one winner and one stale preparation, got %d/%d", passed, stale)
			}
			after, err := pair.capture(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := after.current(); err != nil {
				t.Fatal("concurrent publication left a mixed pair", err)
			}
		})
	}
}

func TestGenerationPairDiagnosticsAndRefusals(t *testing.T) {
	pair := openGenerationTestPair(t, "bbolt")
	before, security, payload := initialGenerationPair(t, pair)
	advanced := security
	advanced.CRL = &generationCRL{Number: security.CRL.Number + 1, DERHash: sha256.Sum256([]byte("public CRL"))}
	anchor, err := pair.anchor.encodeComplete(advanced, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := pair.anchor.publish(t.Context(), before.anchor, anchor); err != nil {
		t.Fatal(err)
	}
	interrupted, err := pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interrupted.current(); !errors.Is(err, ErrGenerationCRLMismatch) {
		t.Fatal("CRL divergence hidden", err)
	}
	if err := pair.publish(t.Context(), interrupted, security, payload); !errors.Is(err, ErrRollback) {
		t.Fatal("explicit completion discarded the CRL floor", err)
	}
	if err := pair.publish(t.Context(), interrupted, advanced, payload); err != nil {
		t.Fatal(err)
	}
	before, err = pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Real configuration transaction after preparation: the later CAS must
	// fail after the anchor commits, and must not be mislabeled as no writes.
	configNext := advanced
	configNext.CRL = &generationCRL{Number: advanced.CRL.Number + 1, DERHash: sha256.Sum256([]byte("newer public CRL"))}
	configRaw, err := pair.configuration.encodeComplete(configNext, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := pair.configuration.publish(t.Context(), before.configuration, configRaw); err != nil {
		t.Fatal(err)
	}
	err = pair.publish(t.Context(), before, configNext, payload)
	if !errors.Is(err, ErrGenerationIncomplete) || !errors.Is(err, database.ErrCompareFailed) || errors.Is(err, ErrPreparationStale) {
		t.Fatal("post-anchor conflict lost its category or cause", err)
	}
	// Matching records can be inspected after the error; publication did not
	// invent success or erase the original transaction failure.
	after, err := pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := after.current(); err != nil {
		t.Fatal(err)
	}
	wrong := pair
	wrong.anchor = pair.configuration
	if _, err := wrong.capture(t.Context()); err == nil {
		t.Fatal("same domain accepted twice")
	}
	if err := pair.anchor.db.Del(generationTable, generationKeys[generationPolicyField]); err != nil {
		t.Fatal(err)
	}
	if _, err := pair.capture(t.Context()); err == nil {
		t.Fatal("partial anchor accepted")
	}
}
