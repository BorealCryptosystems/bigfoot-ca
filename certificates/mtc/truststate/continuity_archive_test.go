// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func replayPacket(t *testing.T, r *crossReader, v *GenerationVerifier, text string, age time.Duration) GenerationLiveEvidenceV1 {
	t.Helper()
	r.entries = letterTree(t, text)
	p := r.packet(t, v, sourceFiles, 0, uint64(len(text)), age)
	if len(text) > 5 {
		path, e := r.entries.ConsistencyProof(0, 5, uint64(len(text)))
		require.NoError(t, e)
		p.Log.PreviousConsistency = path
	}
	return p
}

func TestContinuityPowerCut(t *testing.T) {
	r := newCrossReader(t, 5)
	r.entries = letterTree(t, "ABCD")
	r.advance(t, sourceFiles, 0, 4)
	v := r.verifier(t)
	p := replayPacket(t, r, v, "ABCGH", 0)
	p.Log.PreviousConsistency = []merkle.Hash{merkle.LeafHash([]byte("H"))}
	before := r.capture(t)
	require.ErrorIs(t, r.submit(t, v, p), ErrContinuityProof)
	require.Equal(t, before, r.capture(t))
	candidate := letterTree(t, "ABCG").Root()
	p.Log.Links = []PrefixEvidence{{
		Prefix: GenerationHead{Log: 1, Size: 4, Root: candidate},
		Target: GenerationHead{Log: 1, Size: 5, Root: p.Log.Root},
		Path:   p.Log.PreviousConsistency,
	}}
	require.ErrorIs(t, r.submit(t, v, p), ErrDivergence)
	r.reopen(t, false)
	checkCut(t, r.pending(t).Conflict, 4, 5, letterTree(t, "ABCD").Root(), candidate, p.Log.Root)
}

func TestContinuityReplay(t *testing.T) {
	for _, mode := range []string{"exact", "extensions", "missing", "late", "wrong-key", "partial", "not-covered", "fresh", "siblings", "prefix", "bad-cutoff", "after-cutoff", "mixed", "stale-after-receipt"} {
		t.Run(mode, func(t *testing.T) { exerciseReplay(t, newCrossReader(t, 8), mode) })
	}
}

func exerciseReplay(t *testing.T, r *crossReader, mode string) {
	t.Helper()
	ctx := t.Context()
	key, signer, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	v := r.verifier(t)
	good := replayPacket(t, r, v, "ABCDE", 0)
	bad := replayPacket(t, r, v, "ABCDF", 0)
	examples := make(map[string]GenerationLiveEvidenceV1)
	var cutoff int64
	for _, text := range []string{"ABCDFG", "ABCDFGH", "ABCDFGHA", "ABCDFH"} {
		p := replayPacket(t, r, v, text, 3*time.Minute)
		receipt, e := r.store.IssueArchiveReceipt(ctx, sourceFiles, p.Log, signer)
		require.NoError(t, e)
		cutoff = max(cutoff, receipt.Observed)
		p.Log.Receipt = &receipt
		examples[text] = p
	}
	require.NoError(t, r.submit(t, v, good))
	v = r.verifier(t)
	if mode == "prefix" {
		bad = examples["ABCDFGHA"]
		bad.Log.Receipt = nil
	}
	require.ErrorIs(t, r.submit(t, v, bad), ErrDivergence)
	r.reopen(t, false)
	decision := r.pending(t)
	require.Equal(t, good.Log.Root, decision.Resume.Root)
	scope := HistoricalScope{Key: [32]byte(key), Rejected: GenerationHead{Log: 1, Size: bad.Log.Size, Root: bad.Log.Root}, Relations: CoverExtensions, Cutoff: cutoff}
	switch mode {
	case "exact":
		scope = HistoricalScope{}
	case "not-covered":
		scope.Relations = CoverEqual
	case "prefix":
		scope.Relations = CoverPrefixes
	case "bad-cutoff":
		scope.Cutoff += 3600
	case "late":
		scope.Cutoff = examples["ABCDFG"].Log.Receipt.Observed - 1
	case "wrong-key":
		scope.Key[0] ^= 1
	}
	decision.Scope = scope
	r.doc.PolicyVersion++
	r.doc.Distribution = sourceFiles
	r.doc.Continuity.Sources = []string{sourceFiles, sourcePrivate}
	r.doc.Public = nil
	r.doc.LDP = nil
	r.doc.Resolution = &decision
	now := time.Now()
	raw, approval, proof := localGenerationInput(t, r.doc, []GenerationLogEvidence{good.Log}, now)
	prepared, err := r.store.PrepareLocalGeneration(ctx, raw, approval, proof, now)
	if mode == "bad-cutoff" {
		require.ErrorIs(t, err, ErrState)
		require.NotZero(t, r.pending(t).Conflict)
		return
	}
	require.NoError(t, err)
	_, err = r.store.ApplyGeneration(ctx, prepared, now)
	require.NoError(t, err)
	r.reopen(t, false)
	v = r.verifier(t)
	stable := r.capture(t)
	send := func(p GenerationLiveEvidenceV1) error {
		p.PolicyVersion, p.Digest = v.security.Version, v.security.Digest
		return r.submit(t, v, p)
	}
	check := func(p GenerationLiveEvidenceV1) {
		t.Helper()
		require.ErrorIs(t, send(p), ErrResolvedReplay)
		require.Equal(t, stable, r.capture(t))
		require.NoError(t, v.Current(ctx, time.Now()))
	}
	x := examples["ABCDFG"]
	switch mode {
	case "exact":
		check(bad)
		bad.Log.PreviousConsistency = []merkle.Hash{merkle.EmptyHash()}
		check(bad)
		require.ErrorIs(t, v.CheckDistributionTargets(ctx, sourcePrivate, bad.Log, nil, time.Hour, 0), ErrResolvedReplay)
		x = replayPacket(t, r, v, "ABCDF", time.Second)
	case "extensions":
		for pass := 0; pass < 2; pass++ {
			for _, text := range []string{"ABCDFG", "ABCDFGH", "ABCDFGHA"} {
				check(examples[text])
			}
			if pass == 0 {
				r.entries = letterTree(t, "ABCDEZY")
				r.advance(t, sourceFiles, 5, 7)
				r.doc.PolicyVersion++
				r.doc.Resolution = nil
				r.install(t)
				r.reopen(t, false)
				v = r.verifier(t)
				stable = r.capture(t)
				r.checkHead(t, 7)
			}
		}
		return
	case "prefix":
		tree := letterTree(t, "ABCDFGHA")
		path, err := tree.ConsistencyProof(0, 6, 8)
		require.NoError(t, err)
		x.Log.Links = []PrefixEvidence{{Prefix: GenerationHead{Log: 1, Size: 6, Root: x.Log.Root}, Target: scope.Rejected, Path: path}}
		check(x)
		shared := replayPacket(t, r, v, "ABCD", 3*time.Minute)
		require.Error(t, send(shared))
		require.Equal(t, stable, r.capture(t))
		return
	case "siblings":
		y := examples["ABCDFH"]
		require.ErrorIs(t, v.CheckDistributionTargets(ctx, sourcePrivate, x.Log, &y.Log, time.Hour, 0), ErrDivergence)
		r.reopen(t, false)
		c := r.pending(t)
		checkEqualAlarm(t, c.Conflict, 6, y.Log.Root, x.Log.Root)
		return
	case "missing":
		x.Log.Receipt = nil
	case "partial":
		x.Log.Receipt.Signature[0] ^= 1
	case "fresh":
		x = replayPacket(t, r, v, "ABCDFG", 0)
	case "mixed", "after-cutoff":
		other := replayPacket(t, r, v, "ABCDFG", 4*time.Minute)
		if mode == "mixed" {
			x.Log.Cosigners[1] = other.Log.Cosigners[1]
		} else {
			x.Log.Cosigners = other.Log.Cosigners
		}
	case "stale-after-receipt":
		o, err := qualify(ctx, r.doc, x.Log, r.f.now.Add(-90*time.Second), r.doc.freshness(sourcePrivate))
		require.NoError(t, err)
		require.False(t, o.stale)
		require.False(t, scope.confirms(o))
		return
	}
	require.ErrorIs(t, send(x), ErrDivergence)
	r.reopen(t, false)
	after := r.pending(t)
	require.Equal(t, decision.Resume, after.Resume)
	require.NotZero(t, after.Conflict)
}
