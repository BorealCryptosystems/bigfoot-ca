// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func conflictBytesForTest(t *testing.T, p ConflictCertificateEvidenceV1) []byte {
	t.Helper()
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	return raw
}

func (r *crossReader) pending(t *testing.T) CheckpointResolution {
	t.Helper()
	out, err := r.store.PendingConflict(t.Context(), 1)
	require.NoError(t, err)
	return out
}

func (r *crossReader) decide(t *testing.T, p ConflictCertificateEvidenceV1, der []byte, want GenerationHead) {
	t.Helper()
	pair := r.store.pair
	use, err := OpenGenerationForUse(t.Context(), pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
	require.NoError(t, err)
	out, err := use.VerifyConflictRelative(t.Context(), 1, r.crl, conflictBytesForTest(t, p), der)
	if want.Size == 0 {
		require.Error(t, err)
		require.Nil(t, out)
		return
	}
	require.NoError(t, err)
	require.NotNil(t, out)
	require.True(t, out.Conflict)
	require.Equal(t, want, out.Prefix)
	require.Equal(t, der, out.Certificate.Raw)
	_, err = use.OpenVerifier(t.Context(), 1, r.crl, time.Now())
	require.ErrorIs(t, err, ErrDivergence)
}

// A.4 uses a real relative certificate for D and both signed targets.
// These operations run on each local backend and both shared SQL engines.
func exerciseSDKConflict(t *testing.T, fresh crossFactory) {
	for _, scenario := range []string{"sdk-policy", "sdk-exact", "sdk-exact-long", "sdk-pmax", "sdk-new-view", "sdk-third-recovery", "sdk-abort", "sdk-partial", "sdk-observation"} {
		t.Run(scenario, func(t *testing.T) {
			r := fresh(t, 8)
			ctx := t.Context()
			if scenario == "sdk-policy" {
				leaf := r.fourthLeaf(t)
				_, p := r.conflictProof(t)
				r.coverFourth(t, &p)
				before := r.capture(t)
				require.Nil(t, r.doc.Continuity.AllowConflictCertificate)
				require.True(t, r.doc.Continuity.AllowOlderCertificate)
				r.decide(t, p, leaf, GenerationHead{})
				require.Equal(t, before, r.capture(t))
				refresh := func(enabled bool) {
					r.permitConflict(t, enabled)
					_, current, _, err := r.store.currentDocument(ctx, time.Now())
					require.NoError(t, err)
					p.Evidence.PolicyVersion = current.security.Version
					p.Evidence.Digest = current.security.Digest
				}
				refresh(false)
				require.Contains(t, string(r.capture(t).configuration[generationPolicyField]), "allowConflictCertificate")
				r.decide(t, p, leaf, GenerationHead{})
				refresh(true)
				raw := conflictBytesForTest(t, p)
				// No call can inject a policy grant or use an inspection handle.
				injected := bytes.Replace(raw, []byte("{"), []byte(`{"allowConflictCertificate":true,`), 1)
				out, err := r.store.VerifyConflictRelative(ctx, 1, r.crl, injected, leaf)
				require.Error(t, err)
				require.Nil(t, out)
				pair := r.store.pair
				read, err := OpenGenerationForInspection(ctx, pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
				require.NoError(t, err)
				out, err = read.VerifyConflictRelative(ctx, 1, r.crl, raw, leaf)
				require.ErrorIs(t, err, ErrState)
				require.Nil(t, out)
				r.decide(t, r.shortPrefix(t, p, 3), leaf, GenerationHead{})
				require.Zero(t, r.pending(t).PMax)
				r.decide(t, p, leaf, p.Prefix)
				required := r.pending(t)
				refresh(false)
				r.reopen(t, false)
				r.decide(t, p, leaf, GenerationHead{})
				require.Equal(t, required, r.pending(t))
				return
			}
			r.permitConflict(t, true)
			switch scenario {
			case "sdk-exact-long":
				r.leastObligation(t)
			case "sdk-exact":
				_, p := r.conflictProof(t)
				exact := r.prefixFor(t, p, 3, 1)
				p.AtEnd = &exact
				before := r.capture(t)
				r.decide(t, p, r.f.relative, exact.Prefix)
				require.Equal(t, before, r.capture(t))
				exact.Prefix.Root[0] ^= 1
				r.decide(t, p, r.f.relative, GenerationHead{})
				require.Equal(t, before, r.capture(t))
			case "sdk-pmax":
				_, p := r.conflictAt(t, 1)
				short := p
				short.ConflictPrefixProof = r.prefixFor(t, p, 1, 2)
				r.decide(t, short, r.f.relative, short.Prefix)
				r.decide(t, p, r.f.relative, GenerationHead{})
				require.Equal(t, short.Prefix, r.pending(t).PMax)
				path, err := r.entries.ConsistencyProof(0, 2, 4)
				require.NoError(t, err)
				p.PMaxPath = path
				r.decide(t, p, r.f.relative, p.Prefix)
				r.reopen(t, false)
				r.decide(t, short, r.f.relative, GenerationHead{})
				short.PMaxPath = path
				r.decide(t, short, r.f.relative, short.Prefix)
				require.Equal(t, p.Prefix, r.pending(t).PMax)
				path[0][0] ^= 1
				r.decide(t, short, r.f.relative, GenerationHead{})
				require.Equal(t, p.Prefix, r.pending(t).PMax)
			case "sdk-new-view", "sdk-third-recovery":
				r.thirdHistory(t, scenario == "sdk-new-view")
			default:
				r.interruptDecision(t, scenario)
			}
		})
	}
}

// Distinct complete proofs for both branches ABCDE and ABCDF.
func (r *crossReader) prefixFor(t *testing.T, p ConflictCertificateEvidenceV1, h, n uint64) ConflictPrefixProof {
	t.Helper()
	root, err := r.entries.SubtreeHash(0, n)
	require.NoError(t, err)
	proof := ConflictPrefixProof{Prefix: GenerationHead{Log: 1, Size: n, Root: root}}
	if n != h {
		link, err := r.entries.ConsistencyProof(0, min(h, n), max(h, n))
		require.NoError(t, err)
		proof.Paths = append(proof.Paths, link)
	}
	forward, err := r.entries.ConsistencyProof(0, n, p.Evidence.Log.Size)
	require.NoError(t, err)
	other := append([]merkle.Hash(nil), forward...)
	other[len(other)-1] = merkle.LeafHash([]byte("alternative"))
	proof.Paths = append(proof.Paths, forward, other)
	return proof
}

func (r *crossReader) interruptDecision(t *testing.T, scenario string) {
	t.Helper()
	_, p := r.conflictProof(t)
	raw := conflictBytesForTest(t, p)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	wrapped := *r.store
	before := r.capture(t)
	if scenario == "sdk-observation" {
		wrapped.pair.configuration.db = &observedGenerationDatabase{generationDatabase: wrapped.pair.configuration.db, afterUpdate: cancel}
	} else {
		db := &observedGenerationDatabase{generationDatabase: wrapped.pair.anchor.db}
		if scenario == "sdk-abort" {
			db.beforeUpdate = cancel
		} else {
			db.afterUpdate = cancel
		}
		wrapped.pair.anchor.db = db
	}
	out, err := wrapped.VerifyConflictRelative(ctx, 1, r.crl, raw, r.f.relative)
	require.Nil(t, out)
	require.ErrorIs(t, err, context.Canceled)
	switch scenario {
	case "sdk-abort":
		require.Equal(t, before, r.capture(t))
		require.Zero(t, r.pending(t).PMax)
	case "sdk-partial":
		require.ErrorIs(t, err, ErrGenerationIncomplete)
		out, err = r.store.VerifyConflictRelative(t.Context(), 1, r.crl, raw, r.f.relative)
		require.Nil(t, out)
		require.ErrorIs(t, err, ErrGenerationIncomplete)
		// Explicit completion uses the exact policy. No replay of the decision.
		payload, approval, _ := localGenerationInput(t, r.doc, nil, time.Now())
		prep, err := r.store.PrepareLocalGeneration(t.Context(), payload, approval, nil, time.Now())
		require.NoError(t, err)
		_, err = r.store.ApplyGeneration(t.Context(), prep, time.Now())
		require.NoError(t, err)
	case "sdk-observation":
		require.ErrorIs(t, err, ErrGenerationObservationFailed)
	}
	r.reopen(t, false)
	if scenario != "sdk-abort" {
		require.Equal(t, p.Prefix, r.pending(t).PMax)
	}
	r.decide(t, p, r.f.relative, p.Prefix)
}

// An independently approved third view can preserve Pmax even though
// neither of the two original size-five roots occurs in its history.
func (r *crossReader) thirdHistory(t *testing.T, before bool) {
	t.Helper()
	ctx := t.Context()
	leaf := r.fourthLeaf(t)
	v, p := r.conflictProof(t)
	r.coverFourth(t, &p)
	g := merkle.LeafHash([]byte("G"))
	path, err := r.entries.ConsistencyProof(0, 3, 5)
	require.NoError(t, err)
	path[3] = g
	third := merkle.NodeHash(p.Prefix.Root, g)
	if before {
		// ABCGH arrives during validation, after capture but before the write.
		path[1] = g
		path[3] = merkle.LeafHash([]byte("H"))
		third = merkle.NodeHash(merkle.NodeHash(path[2], merkle.NodeHash(path[0], path[1])), path[3])
		require.True(t, merkle.VerifyConsistency(5, 0, 3, path, r.pending(t).Resume.Root, third))
		branch := signedLDPCheckpoint(t, r.f, 5, third)
		clone := *r.store
		db := &observedGenerationDatabase{generationDatabase: clone.pair.anchor.db}
		clone.pair.anchor.db = db
		db.beforeUpdate = func() {
			db.beforeUpdate = nil
			require.ErrorIs(t, v.CheckLDPTargets(ctx, branch, nil), ErrDivergence)
		}
		out, err := clone.VerifyConflictRelative(ctx, 1, r.crl, conflictBytesForTest(t, p), leaf)
		require.Error(t, err)
		require.Nil(t, out)
		record := r.pending(t)
		require.Len(t, record.Additional, 1)
		require.Equal(t, third, record.Additional[0].Second)
		require.Zero(t, record.PMax)
		r.decide(t, p, leaf, GenerationHead{})
		return
	}
	r.decide(t, p, leaf, p.Prefix)
	record := r.pending(t)
	require.Equal(t, p.Prefix, record.PMax)
	require.True(t, merkle.VerifyConsistency(5, 0, 3, path, record.Resume.Root, third))
	thirdView := signedLDPCheckpoint(t, r.f, 5, third)
	require.ErrorIs(t, v.CheckLDPTargets(ctx, thirdView, nil), ErrDivergence)
	r.reopen(t, false)
	current := r.pending(t)
	require.Len(t, current.Additional, 1)
	require.Equal(t, p.Prefix, current.PMax)
	require.Equal(t, record.Resume, current.Resume)
	r.doc.PolicyVersion++
	r.doc.Distribution = sourceFiles
	r.doc.Continuity.Sources = []string{sourceFiles}
	r.doc.Continuity.AllowConflictCertificate = new(false)
	r.doc.LDP = nil
	r.doc.Public = nil
	e := r.f.signedSize(t, 1, 5, third)
	e.Subtrees = nil
	e.PreviousConsistency = path
	part, err := merkle.BuildPartition([]uint64{0, 4, 5}, func(a, b uint64) (merkle.Hash, error) {
		if a == 4 && b == 5 {
			return g, nil
		}
		return r.entries.SubtreeHash(a, b)
	})
	require.NoError(t, err)
	e.Partition = &part
	attempt := func(approval CheckpointResolution) (*PreparedGeneration, error) {
		approval.Resume = GenerationHead{Log: 1, Size: 5, Root: third}
		r.doc.Resolution = &approval
		now := time.Now()
		payload, digest, proof := localGenerationInput(t, r.doc, []GenerationLogEvidence{e}, now)
		return r.store.PrepareLocalGeneration(ctx, payload, digest, proof, now)
	}
	_, err = attempt(record)
	require.Error(t, err)
	wrong := current
	wrong.PMax.Root[0] ^= 1
	_, err = attempt(wrong)
	require.Error(t, err)
	wrong.PMax = GenerationHead{}
	_, err = attempt(wrong)
	require.Error(t, err)
	e.Partition = nil
	_, err = attempt(current)
	require.ErrorIs(t, err, ErrContinuityProof)
	e.Partition = &part
	require.Equal(t, current, r.pending(t))
	ready, err := attempt(current)
	require.NoError(t, err)
	_, err = r.store.ApplyGeneration(ctx, ready, time.Now())
	require.NoError(t, err)
	r.reopen(t, false)
	_, err = r.store.PendingConflict(ctx, 1)
	require.ErrorIs(t, err, ErrState)
	_, head := r.verifier(t).CapturedHead()
	require.Equal(t, GenerationHead{Log: 1, Size: 5, Root: third}, head)
}

// Both branches share five entries, but the signed certificate subtree
// ends at four. Choose P4, even though the caller can also prove P5.
func (r *crossReader) leastObligation(t *testing.T) {
	t.Helper()
	der := r.fourthLeaf(t)
	r.advance(t, sourceFiles, 0, 3)
	v := r.verifier(t)
	packet := r.packet(t, v, sourcePrivate, 0, 6, 0)
	p4, err := r.entries.SubtreeHash(0, 4)
	require.NoError(t, err)
	p5, err := r.entries.SubtreeHash(0, 5)
	require.NoError(t, err)
	e := merkle.LeafHash([]byte{4})
	g := merkle.LeafHash([]byte("alternative"))
	otherTail := merkle.NodeHash(e, g)
	fork := signedLDPCheckpoint(t, r.f, 6, merkle.NodeHash(p4, otherTail))
	target := signedLDPCheckpoint(t, r.f, 6, packet.Log.Root)
	require.ErrorIs(t, v.CheckLDPTargets(t.Context(), fork, &target), ErrDivergence)
	path := func(a, b uint64) []merkle.Hash {
		x, err := r.entries.ConsistencyProof(0, a, b)
		require.NoError(t, err)
		return x
	}
	long := ConflictPrefixProof{Prefix: GenerationHead{Log: 1, Size: 5, Root: p5}, Paths: [][]merkle.Hash{path(3, 5), path(5, 6), {e, g, p4}}}
	exact := ConflictPrefixProof{Prefix: GenerationHead{Log: 1, Size: 4, Root: p4}, Paths: [][]merkle.Hash{path(3, 4), path(4, 6), {otherTail}}}
	_, current, _, err := r.store.currentDocument(t.Context(), time.Now())
	require.NoError(t, err)
	// Establish that either alternative is valid independently.
	for _, candidate := range []ConflictPrefixProof{long, exact} {
		require.NoError(t, verifyCommonPrefix(current.security.logState(1), GenerationHead{Log: 1, Size: 6, Root: packet.Log.Root}, candidate.Prefix, 4, candidate.Paths))
	}
	proof := ConflictCertificateEvidenceV1{Evidence: packet, ConflictPrefixProof: long, AtEnd: &exact}
	r.coverFourth(t, &proof)
	r.decide(t, proof, der, exact.Prefix)
	r.reopen(t, false)
	require.Equal(t, exact.Prefix, r.pending(t).PMax)
}
