// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPopulationMergeValidity(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		base, c := populationFixture(t, d)
		issued := issueGroupLeaf(t, d, 106, "application")
		receipt, err := d.s.Issuance(issued.ID)
		require.NoError(t, err)
		ctx := t.Context()
		draft := PopulationDraft{
			Base: base, Catalog: c, Action: "merge",
			Author: "operator", Reason: "Combine groups",
			Target: c.Groups[2].ID, Fingerprints: []Digest{issued.Fingerprint},
		}
		// A wholly ineligible merge must not create an empty plan.
		d.s.now = func() time.Time { return receipt.Request.PopulationNotBefore.Add(-time.Second) }
		_, err = d.s.PreparePopulation(ctx, draft)
		require.ErrorIs(t, err, ErrMissing)
		d.s.now = func() time.Time { return receipt.Request.PopulationNotBefore }
		plan, err := d.s.PreparePopulation(ctx, draft)
		require.NoError(t, err)
		require.Equal(t, uint64(1), plan.Count)
		d.s.now = clock
		require.NoError(t, d.s.ApprovePopulation(ctx, plan.Fingerprint(), "approver"))
		d.s.now = func() time.Time { return receipt.Request.PopulationNotAfter }
		_, err = d.g.ActivatePopulation(ctx, d.s, plan.Fingerprint(), "publisher")
		require.ErrorIs(t, err, ErrConflict)
		member, err := d.s.Membership(issued.Fingerprint)
		require.NoError(t, err)
		require.Equal(t, c.Groups[1].ID, member.Current)
		_, err = d.s.PreparePopulation(ctx, draft)
		require.ErrorIs(t, err, ErrMissing)
		draft.Fingerprints = []Digest{issued.Fingerprint, issued.Fingerprint}
		_, err = d.s.PreparePopulation(ctx, draft)
		require.ErrorIs(t, err, ErrInvalid)
	})
}
