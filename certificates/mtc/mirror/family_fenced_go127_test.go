// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package mirror

import (
	"context"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMirrorFencedFamilyRotation(t *testing.T) {
	x := newFamilyFixtureProtocol(t, true)
	first, err := x.family.Log(1)
	require.NoError(t, err)
	second, err := x.family.Log(2)
	require.NoError(t, err)
	third, err := x.family.Log(3)
	require.NoError(t, err)
	c1, records1, sig1 := x.request(t, 1, "first")
	c2, records2, sig2 := x.request(t, 2, "second")
	c3, records3, sig3 := x.request(t, 3, "third")
	digest1, err := ApplyDigest(c1, records1, nil, sig1)
	require.NoError(t, err)
	digest2, err := ApplyDigest(c2, records2, nil, sig2)
	require.NoError(t, err)
	digest3, err := ApplyDigest(c3, records3, nil, sig3)
	require.NoError(t, err)
	claim1 := effect.Claim{Generation: 1, ID: [32]byte{1}, Digest: digest1, Kind: ApplyEffectKind}
	claim2 := effect.Claim{Generation: 2, ID: [32]byte{2}, Digest: digest2, Kind: ApplyEffectKind}
	_, err = second.ApplyFenced(claim2, c2, records2, nil, sig2)
	require.Error(t, err, "the predecessor is not full")
	_, found, err := second.LookupEffect(claim2.ID)
	require.NoError(t, err)
	require.False(t, found, "an invalid target must not consume a receipt")
	_, err = first.Apply(c1, records1, nil, sig1)
	require.ErrorIs(t, err, ErrReplica)
	reply, err := first.ApplyFenced(claim1, c1, records1, nil, sig1)
	require.NoError(t, err)
	_, found, err = second.LookupEffect(claim1.ID)
	require.NoError(t, err)
	require.False(t, found)
	original, err := first.CheckpointNote()
	require.NoError(t, err)
	require.Error(t, x.family.PromotePublic(context.Background(), time.Hour), "local promotion must not bypass v2 confirmation")
	r1, err := x.family.openReplica(1, true)
	require.NoError(t, err)
	// Reuse the component receipt fixture. Its six public input identifiers
	// do not qualify a CA confirmation; that remains an application test.
	snapshot := (&storageFixture{replica: r1, ca: x.ca, candidate: c1, caSignature: sig1}).snapshot(t)
	stored, _, err := r1.StorePublicSnapshotFenced(snapshot)
	require.NoError(t, err)
	_, err = second.ApplyFenced(claim2, c2, records2, nil, sig2)
	require.NoError(t, err)
	_, err = third.ApplyFenced(effect.Claim{Generation: 1, ID: [32]byte{3}, Digest: digest3, Kind: ApplyEffectKind}, c3, records3, nil, sig3)
	require.ErrorIs(t, err, effect.ErrConflict)
	current, err := x.family.current()
	require.NoError(t, err)
	require.Equal(t, uint16(2), current, "stale generation must not create the next log")
	prior, err := first.ApplyFenced(claim1, c1, records1, nil, sig1)
	require.NoError(t, err)
	require.Equal(t, reply, prior)
	r2, err := x.family.openReplica(2, true)
	require.NoError(t, err)
	_, found, err = r2.PublicSnapshot()
	require.NoError(t, err)
	require.False(t, found, "publication is isolated by journal")
	x.close(t)
	_, err = OpenFamily(x.logPath, x.statePath, x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 3, 1, 1)
	require.Error(t, err)
	x.reopen(t)
	first, err = x.family.Log(1)
	require.NoError(t, err)
	note, err := first.CheckpointNote()
	require.NoError(t, err)
	require.Equal(t, original, note)
	r1, err = x.family.openReplica(1, false)
	require.NoError(t, err)
	recovered, found, err := r1.PublicSnapshot()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, stored, recovered)
}

func TestMirrorFencedFamilyObservedReply(t *testing.T) {
	x := newFamilyFixtureProtocol(t, true)
	log, err := x.family.Log(1)
	require.NoError(t, err)
	c, records, signature := x.request(t, 1, "durable")
	digest, err := ApplyDigest(c, records, nil, signature)
	require.NoError(t, err)
	claim := effect.Claim{Generation: 1, ID: [32]byte{1}, Digest: digest, Kind: ApplyEffectKind}
	require.NoError(t, x.family.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		_, first, err := effect.BeginFamilyTransaction(tx, 1, claim)
		require.True(t, first)
		return err
	}))
	_, err = log.ApplyFenced(claim, c, records, nil, signature)
	require.ErrorIs(t, err, effect.ErrUnresolved, "no signature may be created from a pending receipt")
	r, err := x.family.openReplica(1, true)
	require.NoError(t, err)
	_, err = r.apply(c, records, nil, signature, true)
	require.NoError(t, err)
	note, err := r.CheckpointNote()
	require.NoError(t, err)
	x.close(t)
	x.reopen(t)
	log, err = x.family.Log(1)
	require.NoError(t, err)
	_, err = log.ApplyFenced(claim, c, records, nil, signature)
	require.NoError(t, err, "only the already signed result is completed")
	after, err := log.CheckpointNote()
	require.NoError(t, err)
	require.Equal(t, note, after)
}
