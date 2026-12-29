// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

func TestGenerationAcceptanceWindow(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			before, _, _ := initialGenerationPair(t, pair)
			now := time.Now()
			good := generationTimeWindow{start: now.Add(-time.Minute), end: now.Add(time.Minute)}
			if err := pair.anchor.accept(t.Context(), before.anchor, good); err != nil {
				t.Fatal(err)
			}
			// An unchanged head still performs the time-conditioned transaction.
			expired := generationTimeWindow{start: now.Add(-time.Minute), end: now.Add(-time.Second)}
			if err := pair.anchor.accept(t.Context(), before.anchor, expired); !errors.Is(err, ErrValidationExpired) {
				t.Fatalf("expired unchanged head accepted: %v", err)
			}
			altered := before.anchor
			altered[generationPolicyField] = bytes.Clone(altered[generationPolicyField])
			altered[generationPolicyField][0] ^= 1
			if err := pair.anchor.accept(t.Context(), altered, good); err == nil {
				t.Fatal("foreign policy accepted")
			}
			after, err := pair.capture(t.Context())
			if err != nil || !equalGenerationRaw(after.anchor, before.anchor) || !equalGenerationRaw(after.configuration, before.configuration) {
				t.Fatalf("guard changed logical state: %v", err)
			}
		})
	}
}

// An actual configuration writer blocks publication after the separate anchor
// committed. Expiry then prevents delivery, but must not prevent exact durable
// completion in the same call. No substitute store or restart repair is used.
func TestGenerationExpiryBetweenWrites(t *testing.T) {
	pair := openGenerationTestPair(t, "bbolt")
	before, security, payload := initialGenerationPair(t, pair)
	exerciseGenerationExpiryBetweenWrites(t, pair, before, security, payload, func() func() {
		return holdGenerationConfigurationWriter(t, pair)
	})
}

func holdGenerationConfigurationWriter(t *testing.T, pair generationPair) func() {
	t.Helper()
	held, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	writer := make(chan error, 1)
	go func() {
		writer <- pair.configuration.db.(*authoritydb.DB).DB.(database.AtomicStore).Modify(t.Context(),
			database.TransactionLimits{MaxKeyBytes: 255, MaxValueBytes: 4096},
			func(database.WriteTransaction) error {
				close(held)
				<-release
				return nil
			})
	}()
	select {
	case <-held:
	case err := <-writer:
		t.Fatalf("configuration lock unavailable: %v", err)
	}
	return func() {
		once.Do(func() {
			close(release)
			if err := <-writer; err != nil {
				t.Error(err)
			}
		})
	}
}

func exerciseGenerationExpiryBetweenWrites(t *testing.T, pair generationPair, before capturedGenerationPair,
	security generationSecurity, payload []byte, hold func() func(),
) {
	t.Helper()
	security.Heads = append([]generationHead(nil), security.Heads...)
	security.Heads[0].Size++
	security.Heads[0].Root[0] ^= 1
	anchor, err := pair.anchor.encodeComplete(security, payload)
	if err != nil {
		t.Fatal(err)
	}
	unlock := hold()
	defer unlock()
	window := generationTimeWindow{start: time.Now().Add(-time.Minute), end: time.Now().Add(2 * time.Second)}
	done := make(chan error, 1)
	go func() { done <- pair.publishWithWindow(t.Context(), before, security, payload, &window) }()
	// The window bounds this real-lock experiment, not product supervision.
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		observed, _, err := pair.anchor.capture(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if equalGenerationRaw(observed, anchor) {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("publication ended before anchor observation: %v", err)
		case <-ticker.C:
			if !time.Now().Before(window.end) {
				t.Fatal("anchor not committed during valid window")
			}
		}
	}
	<-time.After(time.Until(window.end.Add(20 * time.Millisecond)))
	unlock()
	if err := <-done; !errors.Is(err, ErrValidationExpired) || errors.Is(err, ErrGenerationIncomplete) {
		t.Fatalf("expiry left incomplete publication or accepted result: %v", err)
	}
	after, err := pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	current, err := after.current()
	if err != nil || !equalGenerationHeads(current.security.Heads, security.Heads) {
		t.Fatalf("committed head not completed coherently: %v", err)
	}
}
