// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"time"
)

// Observe real vote validation and mismatch classification separately.
func CompareCheckpointResponsesForTest(ctx context.Context, reader DistributionClient, view *truststate.GenerationVerifier, note, mirrorNote []byte, limits GenerationDistributionLimits) error {
	seen := view.DistributionObservation()
	_, a := observeNote(ctx, reader, view, note, limits, seen, "c2sp-public", true, seen.ObservedAt())
	if a != nil && !errors.Is(a, ErrRemote) {
		return a
	}
	_, b := observeNote(ctx, reader, view, mirrorNote, limits, seen, "c2sp-public", true, time.Now().UTC())
	return mismatchedNotes(ctx, a, b)
}

var ReadVotesAtForTest = readCheckpointVotesAt

// Exercise the same network and verifier paths, pausing the caller
// between receipt and processing without changing any clock.
func pauseAfterReceipt(until time.Time) observeDistribution {
	return func(v *truststate.GenerationVerifier) truststate.DistributionObservation {
		seen := v.DistributionObservation()
		time.Sleep(time.Until(until))
		return seen
	}
}
func (client GenerationPublicClient) DelayedPublicForTest(ctx context.Context, index uint64, until time.Time) (*truststate.GenerationLiveSubtree, error) {
	return client.fetchObserved(ctx, index, pauseAfterReceipt(until))
}
func (client GenerationDistributionClient) DelayedPrivateForTest(ctx context.Context, index uint64, until time.Time) (*truststate.GenerationLiveSubtree, error) {
	return client.fetchObserved(ctx, index, nil, pauseAfterReceipt(until))
}

func ReadCheckpointVotesForTest(ctx context.Context, reader DistributionClient, view *truststate.GenerationVerifier, note []byte, limits GenerationDistributionLimits) (truststate.GenerationLogEvidence, error) {
	return readCheckpointVotesAt(ctx, reader, view, note, limits, time.Now().UTC())
}
