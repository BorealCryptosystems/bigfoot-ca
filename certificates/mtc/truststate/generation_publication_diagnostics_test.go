// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"errors"
	"github.com/smallstep/nosql/database"
	"testing"
	"time"
)

func TestGenerationNativeRefusalHasNoIncompleteMarker(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, kind := range []string{"invalid", "unsupported", "closed"} {
			t.Run(driver+"/"+kind, func(t *testing.T) {
				pair := openGenerationTestPair(t, driver)
				before, security, payload := initialGenerationPair(t, pair)
				native := pair.anchor.db
				observer := &observedGenerationDatabase{generationDatabase: native}
				pair.anchor.db = observer
				want := database.ErrInvalidTransaction
				switch kind {
				case "invalid":
					observer.amendBatch = func(tx *database.Tx) { tx.Operations = append(tx.Operations, nil) }
				case "unsupported":
					want = database.ErrOpNotSupported
					observer.amendBatch = func(tx *database.Tx) { tx.CreateTable([]byte("forbidden_schema")) }
				case "closed":
					want = database.ErrTransactionClosed
					observer.beforeUpdate = func() {
						if err := native.(interface{ Shutdown() error }).Shutdown(); err != nil {
							t.Fatal(err)
						}
					}
				}
				window := generationTimeWindow{start: time.Now().Add(-time.Minute), end: time.Now().Add(time.Minute)}
				err := pair.publishWithWindow(t.Context(), before, security, payload, &window)
				if !errors.Is(err, want) || errors.Is(err, ErrGenerationIncomplete) {
					t.Fatal("native refusal mislabeled", err)
				}
				// All errors above are produced by the real nosql driver. For invalid
				// batches the input, not the result, is faulted before native validation.
				config, _, err := pair.configuration.capture(t.Context())
				if err != nil || !equalGenerationRaw(config, before.configuration) {
					t.Fatal("configuration changed", err)
				}
				if kind != "closed" {
					anchor, _, err := pair.anchor.capture(t.Context())
					if err != nil || !equalGenerationRaw(anchor, before.anchor) {
						t.Fatal("anchor changed", err)
					}
				}
			})
		}
	}
}

func TestGenerationPostWriteObservationDiagnostics(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			before, security, payload := initialGenerationPair(t, pair)
			// A second real publisher engages its anchor during the first call's
			// readback. Its matching configuration is completed explicitly below.
			var second capturedGenerationPair
			var next generationSecurity
			interrupted := pair
			interrupted.configuration.db = &observedGenerationDatabase{generationDatabase: pair.configuration.db, afterUpdate: func() {
				var err error
				second, err = pair.capture(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				current, err := second.current()
				if err != nil {
					t.Fatal(err)
				}
				next = current.security
				next.Heads = append([]generationHead(nil), next.Heads...)
				next.Heads[0].Size++
				next.Heads[0].Root[0]++
				raw, err := pair.anchor.encodeComplete(next, payload)
				if err != nil {
					t.Fatal(err)
				}
				if err := pair.anchor.publish(t.Context(), second.anchor, raw); err != nil {
					t.Fatal(err)
				}
			}}
			window := generationTimeWindow{start: time.Now().Add(-time.Minute), end: time.Now().Add(time.Minute)}
			err := interrupted.publishWithWindow(t.Context(), before, security, payload, &window)
			if !errors.Is(err, ErrHeadConflict) || errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("other publisher confused with own outcome", err)
			}
			raw, err := pair.configuration.encodeComplete(next, payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := pair.configuration.publish(t.Context(), second.configuration, raw); err != nil {
				t.Fatal(err)
			}
			current, err := pair.capture(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := current.current(); err != nil {
				t.Fatal(err)
			}
			// Both writes commit before cancellation prevents the final observation.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			canceled := pair
			canceled.configuration.db = &observedGenerationDatabase{generationDatabase: pair.configuration.db, afterUpdate: cancel}
			err = canceled.publishWithWindow(ctx, current, next, payload, &window)
			if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrGenerationObservationFailed) || errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("lost post-write marker", err)
			}
			after, err := pair.capture(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := after.current(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
