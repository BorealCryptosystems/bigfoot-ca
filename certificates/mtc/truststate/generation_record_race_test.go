// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"context"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Only public artifacts pass between the two readers.
type journalStep struct {
	Action                      string
	Packet, Leaf, Evidence, CRL []byte
	Approval                    TrustTransitionApproval
}

func (s journalStep) apply(t *testing.T, peer *GenerationStore) {
	t.Helper()
	ctx := t.Context()
	switch s.Action {
	case "resolve", "complete":
		prepared, err := peer.PrepareLocalGeneration(ctx, s.Packet, s.Approval, s.Evidence, time.Now())
		require.NoError(t, err)
		result, err := peer.ApplyGeneration(ctx, prepared, time.Now())
		require.NoError(t, err)
		if s.Action == "complete" {
			require.Equal(t, GenerationMetadataCompleted, result.Application)
		} else {
			require.Equal(t, GenerationInstalled, result.Application)
		}
	case "prefix":
		result, err := peer.VerifyConflictRelative(ctx, 1, s.CRL, s.Packet, s.Leaf)
		require.NoError(t, err)
		require.True(t, result.Conflict)
		require.Equal(t, uint64(4), result.Prefix.Size)
	case "conflict", "replay":
		v, err := peer.OpenVerifier(ctx, 1, s.CRL, time.Now())
		require.NoError(t, err)
		status, err := v.SubmitCheckpointWithResult(ctx, s.Packet)
		require.Zero(t, status)
		if s.Action == "conflict" {
			require.ErrorIs(t, err, ErrDivergence)
		} else {
			require.ErrorIs(t, err, ErrResolvedReplay)
		}
	case "revoke":
		snapshot, err := peer.ReadGeneration(ctx, time.Now())
		require.NoError(t, err)
		_, err = peer.RefreshGenerationCRL(ctx, snapshot.Version, snapshot.Digest, s.CRL, time.Now())
		require.NoError(t, err)
	default:
		t.Fatal("unknown peer operation")
	}
}

var journalOrders = []string{
	"policy-completion",
	"pmax-before-resolution", "resolution-before-pmax",
	"conflict-before-confirmation", "confirmation-before-conflict",
	"replay-before-renewal", "renewal-before-replay",
	"revocation-before-validation", "validation-before-revocation",
}

func TestGenerationSecurityOrders(t *testing.T) {
	localCrossReaders(t, func(t *testing.T, fresh crossFactory) {
		for _, order := range journalOrders {
			t.Run(order, func(t *testing.T) {
				r := fresh(t, 8)
				pair := r.store.pair
				exerciseJournalOrder(t, r, order, func(step journalStep) {
					peer, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
					require.NoError(t, err)
					step.apply(t, peer)
				})
			})
		}
	})
}

func exerciseJournalOrder(t *testing.T, r *crossReader, order string, run func(journalStep)) {
	t.Helper()
	ctx := t.Context()
	switch order {
	case "policy-completion":
		r.advance(t, sourceFiles, 0, 3)
		before := r.capture(t)
		r.doc.PolicyVersion++
		payload, approval, _ := localGenerationInput(t, r.doc, nil, time.Now())
		prepared, err := r.store.PrepareLocalGeneration(ctx, payload, approval, nil, time.Now())
		require.NoError(t, err)
		interrupted, cancel := context.WithCancel(ctx)
		defer cancel()
		prepared.pair.anchor.db = &observedGenerationDatabase{generationDatabase: prepared.pair.anchor.db, afterUpdate: cancel}
		_, err = r.store.ApplyGeneration(interrupted, prepared, time.Now())
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, ErrGenerationIncomplete)
		partial := r.capture(t)
		_, err = partial.current()
		require.ErrorIs(t, err, ErrGenerationIncomplete)
		require.Equal(t, before.configuration, partial.configuration)
		require.NotEqual(t, before.anchor, partial.anchor)
		_, err = r.store.ReadGeneration(ctx, time.Now())
		require.ErrorIs(t, err, ErrGenerationIncomplete)
		require.Equal(t, partial, r.capture(t))
		run(journalStep{Action: "complete", Packet: payload, Approval: approval})
		after := r.capture(t)
		require.Equal(t, partial.anchor, after.anchor)
		require.Equal(t, r.doc.PolicyVersion, checkJournalPair(t, after).Version)
		r.checkHead(t, 3)
	case "pmax-before-resolution", "resolution-before-pmax":
		r.permitConflict(t, true)
		leaf := r.fourthLeaf(t)
		_, proof := r.conflictProof(t)
		r.coverFourth(t, &proof)
		raw := conflictBytesForTest(t, proof)
		payload, approval, evidence := prepareJournalResolution(t, r, 7)
		if order == "pmax-before-resolution" {
			prepared, err := r.store.PrepareLocalGeneration(ctx, payload, approval, evidence, time.Now())
			require.NoError(t, err)
			run(journalStep{Action: "prefix", Packet: raw, Leaf: leaf, CRL: r.crl})
			_, err = r.store.ApplyGeneration(ctx, prepared, time.Now())
			require.ErrorIs(t, err, ErrHeadConflict)
			h := checkJournalPair(t, r.capture(t)).logState(1)
			require.Equal(t, proof.Prefix, h.PMax)
			require.Equal(t, uint64(3), h.Size)
			require.True(t, h.frozen())
		} else {
			writer := *r.store
			writer.pair.anchor.db = &observedGenerationDatabase{generationDatabase: writer.pair.anchor.db, beforeUpdate: func() {
				run(journalStep{Action: "resolve", Packet: payload, Approval: approval, Evidence: evidence})
			}}
			result, err := writer.VerifyConflictRelative(ctx, 1, r.crl, raw, leaf)
			require.Nil(t, result)
			require.ErrorIs(t, err, ErrGenerationChanged)
			h := checkJournalPair(t, r.capture(t)).logState(1)
			require.Len(t, h.Resolved, 1)
			require.Equal(t, uint64(7), h.Size)
			require.False(t, h.frozen())
			require.Zero(t, h.PMax)
		}
	case "conflict-before-confirmation", "confirmation-before-conflict":
		r.advance(t, sourceFiles, 0, 5)
		v := r.verifier(t)
		fork := r.f.signedSize(t, 1, 5, merkle.LeafHash([]byte("new opinion")))
		packet := crossBytes(t, r.packet(t, v, sourceFiles, 0, 5, 0))
		observe := &observedGenerationDatabase{generationDatabase: v.store.pair.anchor.db}
		v.store.pair.anchor.db = observe
		interleave := func() {
			observe.beforeUpdate, observe.afterUpdate = nil, nil
			run(journalStep{Action: "conflict", Packet: checkpointPacket(t, v, fork), CRL: r.crl})
		}
		if order == "conflict-before-confirmation" {
			observe.beforeUpdate = interleave
		} else {
			observe.afterUpdate = interleave
		}
		status, err := v.SubmitCheckpointWithResult(ctx, packet)
		if order == "conflict-before-confirmation" {
			require.Zero(t, status)
			require.ErrorIs(t, err, ErrDivergence)
		} else {
			require.NoError(t, err)
			require.Equal(t, HeadConfirmedSameSize, status)
		}
		head := checkJournalPair(t, r.capture(t)).logState(1)
		require.Equal(t, v.security.head(1).Root, head.Root)
		require.Equal(t, fork.Root, head.Conflict.Second)
	case "replay-before-renewal", "renewal-before-replay":
		r.advance(t, sourceFiles, 0, 5)
		v := r.verifier(t)
		fork := r.f.signedSize(t, 1, 5, merkle.LeafHash([]byte("historical")))
		require.ErrorIs(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, fork)), ErrDivergence)
		payload, approval, evidence := prepareJournalResolution(t, r, 5)
		journalStep{Action: "resolve", Packet: payload, Approval: approval, Evidence: evidence}.apply(t, r.store)
		v = r.verifier(t)
		exact := checkpointPacket(t, v, fork)
		f := r.f
		f.now = f.now.Add(-time.Second)
		renewed := checkpointPacket(t, v, f.signedSize(t, 1, 5, fork.Root))
		before := r.capture(t)
		if order == "replay-before-renewal" {
			run(journalStep{Action: "replay", Packet: exact, CRL: r.crl})
			require.Equal(t, before, r.capture(t))
			require.ErrorIs(t, v.SubmitCheckpoint(ctx, renewed), ErrDivergence)
		} else {
			run(journalStep{Action: "conflict", Packet: renewed, CRL: r.crl})
			alreadyFrozen := r.capture(t)
			require.ErrorIs(t, v.SubmitCheckpoint(ctx, exact), ErrDivergence)
			require.Equal(t, alreadyFrozen, r.capture(t))
		}
		h := checkJournalPair(t, r.capture(t)).logState(1)
		require.Len(t, h.Resolved, 1)
		require.Equal(t, fork.Root, h.Conflict.Second)
		require.NotEqual(t, h.Resolved[0].Pairs[0].SecondID, h.Conflict.SecondID)
	case "revocation-before-validation", "validation-before-revocation":
		r.advance(t, sourceFiles, 0, 5)
		v := r.verifier(t)
		input := crossBytes(t, r.packet(t, v, sourceLDP, 0, 5, 0))
		live, err := v.AcquireSubtree(ctx, input, time.Hour, 0, time.Now())
		require.NoError(t, err)
		observe := &observedGenerationDatabase{generationDatabase: v.store.pair.anchor.db}
		v.store.pair.anchor.db = observe
		revoke := func() {
			observe.beforeUpdate, observe.afterUpdate = nil, nil
			run(journalStep{Action: "revoke", CRL: r.f.crl(t, 8, true)})
		}
		if order == "validation-before-revocation" {
			observe.afterUpdate = revoke
		} else {
			observe.beforeUpdate = revoke
		}
		leaf, err := live.VerifyRelative(ctx, r.f.relative, time.Now())
		if order == "validation-before-revocation" {
			require.NoError(t, err)
			require.Equal(t, r.f.relative, leaf.Raw)
			leaf, err = live.VerifyRelative(ctx, r.f.relative, time.Now())
		}
		require.Nil(t, leaf)
		require.ErrorIs(t, err, ErrGenerationCRLChanged)
		require.Equal(t, uint64(8), checkJournalPair(t, r.capture(t)).CRL.Number)
	default:
		t.Fatal("unregistered journal ordering")
	}
}
