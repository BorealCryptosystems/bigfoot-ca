// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGenerationSubmissionOutcome(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
			d := f.document
			d.Logs = nil
			d.Continuity = &ContinuityPolicy{Sources: []string{"files", "c2sp-private"}, MaxAgeSeconds: 120, AllowBootstrap: true, AllowOlderCertificate: true}
			pair := openGenerationTestPair(t, driver)
			store, err := OpenGenerationForUpdate(ctx, pair.configuration.db, pair.anchor.db, d.Instance, 1<<20)
			require.NoError(t, err)
			installUsageGeneration(t, store, d, nil, f.now)
			v, err := store.OpenVerifier(ctx, 1, nil, f.now)
			require.NoError(t, err)
			payload := checkpointPacket(t, v, f.evidence)
			got, err := v.SubmitCheckpointWithResult(ctx, payload)
			require.NoError(t, err)
			require.Equal(t, HeadAdvanced, got)
			before, err := store.ExportGenerationHeads(ctx)
			require.NoError(t, err)
			require.Len(t, before.Heads, 1)
			require.Equal(t, f.evidence.Root, before.Heads[0].Root)

			// Reuse the original verifier. Its captured state predates both calls.
			got, err = v.SubmitCheckpointWithResult(ctx, payload)
			require.NoError(t, err)
			require.Equal(t, HeadConfirmedSameSize, got)
			got, err = v.SubmitCheckpointWithResult(ctx, nil)
			require.Error(t, err)
			require.Zero(t, got)
			after, err := store.ExportGenerationHeads(ctx)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}
