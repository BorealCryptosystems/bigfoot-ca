// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestGenerationAnnouncementsRetainedOnly(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			f := newGenerationUsageFixture(t)
			pair := openGenerationTestPair(t, driver)
			store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			installUsageGeneration(t, store, f.document, []GenerationLogEvidence{f.evidence}, f.now)
			view, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
			if err != nil {
				t.Fatal(err)
			}
			before, err := store.pair.capture(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			result, err := view.Announcement(t.Context(), f.now)
			if err != nil {
				t.Fatal(err)
			}
			expected, err := certificate.LandmarkTrustAnchorID(f.document.Instance.CAID, 1, f.document.Logs[0].Retained[0].Number)
			if err != nil || result.Version != f.document.PolicyVersion || result.LogNumber != 1 ||
				len(result.TrustAnchorIDs) != 1 || !bytes.Equal(expected, result.TrustAnchorIDs[0]) {
				t.Fatal("incorrect exact announcement", err, result)
			}
			result.CAID[0] ^= 1
			result.TrustAnchorIDs[0][0] ^= 1
			again, err := view.Announcement(t.Context(), f.now)
			if err != nil || !bytes.Equal(again.TrustAnchorIDs[0], expected) {
				t.Fatal("aliased announcement", err)
			}
			expired, err := view.Announcement(t.Context(), f.now.Add(time.Minute))
			if err != nil || len(expired.TrustAnchorIDs) != 0 {
				t.Fatal("expired landmark announced", err)
			}
			after, err := store.pair.capture(t.Context())
			if err != nil || !equalGenerationRaw(before.configuration, after.configuration) || !equalGenerationRaw(before.anchor, after.anchor) {
				t.Fatal("announcement mutated trust", err)
			}
			f.document.PolicyVersion++
			f.document.Logs[0].Retained = nil
			installUsageGeneration(t, store, f.document, nil, f.now)
			if _, err := view.Announcement(t.Context(), f.now); !errors.Is(err, ErrGenerationChanged) {
				t.Fatal("stale verifier accepted", err)
			}
			current, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
			if err != nil {
				t.Fatal(err)
			}
			empty, err := current.Announcement(t.Context(), f.now)
			if err != nil || len(empty.TrustAnchorIDs) != 0 {
				t.Fatal("distribution-only landmark announced", err)
			}
		})
	}
}
