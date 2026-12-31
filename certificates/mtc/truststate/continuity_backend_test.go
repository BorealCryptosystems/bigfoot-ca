// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type crossFactory func(*testing.T, uint64) *crossReader

// Every scenario starts from a new policy, key set and independent pair of
// storage handles. The caller owns the handles until the subtest finishes.
func newBackendCrossReader(t *testing.T, size uint64, pair generationPair) *crossReader {
	t.Helper()
	r := newCrossFixture(t, size)
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
	require.NoError(t, err)
	r.store = store
	r.install(t)
	return r
}

func localCrossReaders(t *testing.T, exercise func(*testing.T, crossFactory)) {
	t.Helper()
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			exercise(t, func(t *testing.T, size uint64) *crossReader {
				t.Helper()
				return newBackendCrossReader(t, size, openGenerationTestPair(t, driver))
			})
		})
	}
}

func TestContinuityCompetition(t *testing.T) {
	localCrossReaders(t, exerciseContinuityCompetition)
}

func TestGenerationPostCommitObservation(t *testing.T) {
	localCrossReaders(t, exerciseGenerationPostCommitObservation)
}

func TestGenerationApplicationOutcome(t *testing.T) {
	localCrossReaders(t, exerciseGenerationApplicationOutcome)
}
