// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
)

// Rendezvous instrumentation delegates every operation to the real database.
// It changes only scheduling, never a value, outcome, clock or storage result.
type observedGenerationDatabase struct {
	generationDatabase
	beforeUpdate func()
	amendBatch   func(*database.Tx)
	afterUpdate  func()
}

func (d *observedGenerationDatabase) TransactionScope() database.TransactionScope {
	return database.ScopeOf(d.generationDatabase)
}
func (d *observedGenerationDatabase) NoSQLDB() database.DB { return d.generationDatabase }
func (d *observedGenerationDatabase) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if d.beforeUpdate != nil {
		d.beforeUpdate()
	}
	if d.amendBatch != nil {
		d.amendBatch(tx)
	}
	err := d.generationDatabase.UpdateContext(ctx, tx)
	if err == nil && d.afterUpdate != nil {
		d.afterUpdate()
	}
	return err
}
func (d *observedGenerationDatabase) UpdateWithClockContext(ctx context.Context, tx *database.Tx) error {
	if d.beforeUpdate != nil {
		d.beforeUpdate()
	}
	if d.amendBatch != nil {
		d.amendBatch(tx)
	}
	err := d.generationDatabase.(database.ContextClockedUpdater).UpdateWithClockContext(ctx, tx)
	if err == nil && d.afterUpdate != nil {
		d.afterUpdate()
	}
	return err
}

// Deliberately expose only the ordinary contract of the same real handle.
type unclockedGenerationDatabase struct{ generationDatabase }

func (d *unclockedGenerationDatabase) NoSQLDB() database.DB { return d.generationDatabase }

func TestGenerationConflictDiagnostics(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) { exerciseGenerationConflictDiagnostics(t, openGenerationTestPair(t, driver)) })
	}
}

func exerciseGenerationConflictDiagnostics(t *testing.T, pair generationPair) {
	t.Helper()
	before, security, payload := initialGenerationPair(t, pair)
	window := generationTimeWindow{start: time.Now().Add(-time.Hour), end: time.Now().Add(time.Hour)}
	unavailable := pair
	unavailable.anchor.db = &unclockedGenerationDatabase{pair.anchor.db}
	err := unavailable.publishWithWindow(t.Context(), before, security, payload, &window)
	if !errors.Is(err, database.ErrOpNotSupported) || errors.Is(err, ErrGenerationIncomplete) {
		t.Fatal("preflight mislabeled as incomplete", err)
	}
	after, err := pair.capture(t.Context())
	if err != nil || !equalGenerationRaw(before.anchor, after.anchor) || !equalGenerationRaw(before.configuration, after.configuration) {
		t.Fatal("preflight wrote", err)
	}
	for _, kind := range []string{"head", "policy", "revocation"} {
		before, err := pair.capture(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		current, err := before.current()
		if err != nil {
			t.Fatal(err)
		}
		next := current.security
		nextPayload := append([]byte(nil), current.policy.Payload...)
		want := ErrHeadConflict
		switch kind {
		case "head":
			next.Heads = append([]generationHead(nil), next.Heads...)
			next.Heads = append(next.Heads, generationHead{Log: next.Heads[len(next.Heads)-1].Log + 1, Size: 1, Root: [32]byte{2}})
		case "policy":
			next.Version++
			nextPayload = append(nextPayload, '2')
			next.Digest = sha256.Sum256(nextPayload)
			want = ErrGenerationChanged
		case "revocation":
			status := *next.CRL
			status.Number++
			status.DERHash[0]++
			next.CRL = &status
			want = ErrGenerationCRLChanged
		}
		if err := pair.publish(t.Context(), before, next, nextPayload); err != nil {
			t.Fatal(err)
		}
		err = pair.anchor.accept(t.Context(), before.anchor, window)
		if !errors.Is(err, want) || errors.Is(err, ErrPreparationStale) || errors.Is(err, ErrGenerationIncomplete) {
			t.Fatal(kind, "conflict misclassified", err)
		}
	}
	// Another real publication completes after this call's configuration write,
	// before this call confirms acceptance. No incomplete pair is left behind.
	before, err = pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	current, err := before.current()
	if err != nil {
		t.Fatal(err)
	}
	interleaved := pair
	interleaved.configuration.db = &observedGenerationDatabase{generationDatabase: pair.configuration.db, afterUpdate: func() {
		captured, err := pair.capture(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		live, err := captured.current()
		if err != nil {
			t.Fatal(err)
		}
		newer := live.security
		newer.Heads = append([]generationHead(nil), newer.Heads...)
		newer.Heads[0].Size++
		newer.Heads[0].Root[0]++
		if err := pair.publish(t.Context(), captured, newer, live.policy.Payload); err != nil {
			t.Fatal(err)
		}
	}}
	err = interleaved.publishWithWindow(t.Context(), before, current.security, current.policy.Payload, &window)
	if !errors.Is(err, ErrHeadConflict) || errors.Is(err, ErrPreparationStale) || errors.Is(err, ErrGenerationIncomplete) {
		t.Fatal("completed pair mislabeled", err)
	}
	after, err = pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := after.current(); err != nil {
		t.Fatal("pair not coherent", err)
	}
}

func TestGenerationLocalExpiryBetweenWrites(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			before, security, payload := initialGenerationPair(t, pair)
			security.Heads = append([]generationHead(nil), security.Heads...)
			security.Heads[0].Size++
			security.Heads[0].Root[0]++
			window := generationTimeWindow{start: time.Now().Add(-time.Minute), end: time.Now().Add(10 * time.Second)}
			expected, err := pair.anchor.encodeComplete(security, payload)
			if err != nil {
				t.Fatal(err)
			}
			pair.configuration.db = &observedGenerationDatabase{generationDatabase: pair.configuration.db, beforeUpdate: func() {
				actual, _, err := pair.anchor.capture(t.Context())
				if err != nil || !equalGenerationRaw(actual, expected) {
					t.Fatal("anchor not actually committed", err)
				}
				if !time.Now().Before(window.end) {
					t.Fatal("anchor committed too late for this bounded experiment")
				}
				<-time.After(time.Until(window.end.Add(20 * time.Millisecond)))
			}}
			err = pair.publishWithWindow(t.Context(), before, security, payload, &window)
			if !errors.Is(err, ErrValidationExpired) || errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("expiry outcome", err)
			}
			after, err := pair.capture(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			current, err := after.current()
			if err != nil || !equalGenerationHeads(current.security.Heads, security.Heads) {
				t.Fatal("expiry tore pair", err)
			}
		})
	}
}
