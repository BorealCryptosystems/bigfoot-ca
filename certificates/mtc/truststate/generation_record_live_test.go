// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func TestGenerationSecurityForeignDomains(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			r := newLocalCrossReader(t, 8, driver)
			r.advance(t, sourceFiles, 0, 3)
			before := r.capture(t)
			pair := r.store.pair
			for _, marker := range []byte{1, 2, 3, 4, 0xff} {
				for roles := 1; roles <= 3; roles++ {
					for fields := 1; fields <= 3; fields++ {
						t.Run(fmt.Sprintf("%02x-%d-%d", marker, roles, fields), func(t *testing.T) {
							for i, domain := range []generationDomain{pair.configuration, pair.anchor} {
								raw := []generationRaw{before.configuration, before.anchor}[i]
								if roles&(1<<i) == 0 {
									continue
								}
								for j, field := range []int{generationFormatField, generationSecurityField} {
									if fields&(1<<j) == 0 {
										continue
									}
									changed := bytes.Clone(raw[field])
									changed[0] = marker
									require.NoError(t, domain.db.Set(generationTable, generationKeys[field], changed))
								}
							}
							for _, open := range []func() (*GenerationStore, error){
								func() (*GenerationStore, error) {
									return OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
								},
								func() (*GenerationStore, error) {
									return OpenGenerationForInspection(t.Context(), pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
								},
								func() (*GenerationStore, error) {
									return OpenGenerationForUse(t.Context(), pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
								},
							} {
								got, err := open()
								require.ErrorIs(t, err, ErrGenerationFormat)
								require.Nil(t, got)
							}
							for i, domain := range []generationDomain{pair.configuration, pair.anchor} {
								raw := []generationRaw{before.configuration, before.anchor}[i]
								observed, present, err := domain.capture(t.Context())
								require.NoError(t, err)
								require.True(t, present)
								for j, field := range []int{generationFormatField, generationSecurityField} {
									if roles&(1<<i) == 0 || fields&(1<<j) == 0 {
										continue
									}
									require.Equal(t, marker, observed[field][0])
									observed[field][0] = raw[field][0]
									require.NoError(t, domain.db.Set(generationTable, generationKeys[field], raw[field]))
								}
								require.Equal(t, raw, observed)
							}
						})
					}
				}
			}
			require.Equal(t, before, r.capture(t))
		})
	}
}

func checkJournalPair(t *testing.T, pair capturedGenerationPair) generationSecurity {
	t.Helper()
	current, err := pair.current()
	require.NoError(t, err)
	for _, raw := range []generationRaw{pair.configuration, pair.anchor} {
		require.Equal(t, []byte{0x4d}, raw[generationFormatField])
		wire := raw[generationSecurityField]
		require.Equal(t, byte(0x4d), wire[0])
		got, err := decodeGenerationSecurityShape(wire)
		require.NoError(t, err)
		require.Equal(t, current.security, got)
		limits := generationRecordLimits{MaxHeads: max(1, len(got.Heads)), MaxRanges: len(got.Ranges)}
		serialized, err := encodeGenerationSecurity(got, limits)
		require.NoError(t, err)
		require.Equal(t, wire, serialized)
	}
	require.Equal(t, pair.configuration[generationSecurityField], pair.anchor[generationSecurityField])
	require.Len(t, pair.anchor[generationPolicyField], 40)
	require.Greater(t, len(pair.configuration[generationPolicyField]), 40)
	return current.security
}

func prepareJournalResolution(t *testing.T, r *crossReader, n uint64) ([]byte, TrustTransitionApproval, []byte) {
	t.Helper()
	resolution := r.pending(t)
	root, err := r.entries.SubtreeHash(0, n)
	require.NoError(t, err)
	e := r.f.signedSize(t, 1, n, root)
	e.Subtrees = nil
	e.PreviousConsistency, err = r.entries.ConsistencyProof(0, resolution.Resume.Size, n)
	require.NoError(t, err)
	if resolution.PMax.Size != 0 {
		p, err := merkle.BuildPartition([]uint64{0, resolution.PMax.Size, n}, r.entries.SubtreeHash)
		require.NoError(t, err)
		e.Partition = &p
	}
	resolution.Resume = GenerationHead{Log: 1, Size: n, Root: root}
	d := cloneGenerationDocument(t, r.doc)
	d.Distribution = sourceFiles
	d.Continuity.Sources = []string{sourceFiles}
	d.LDP = nil
	d.Public = nil
	d.PolicyVersion++
	d.Resolution = &resolution
	return localGenerationInput(t, d, []GenerationLogEvidence{e}, time.Now())
}

func TestGenerationSecurityLifecycle(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			r := newLocalCrossReader(t, 8, driver)
			t.Run("reserved-journals", func(t *testing.T) { exerciseRecordReserve(t, newLocalCrossReader(t, 8, driver)) })
			require.Empty(t, checkJournalPair(t, r.capture(t)).Heads)
			r.permitConflict(t, true)
			der := r.fourthLeaf(t)
			r.advance(t, sourceFiles, 0, 3)
			first := checkJournalPair(t, r.capture(t)).logState(1)
			require.Equal(t, uint64(3), first.Size)
			v := r.verifier(t)
			e := r.packet(t, v, sourceLDP, 0, 5, 0)
			p, err := r.entries.SubtreeHash(0, 4)
			require.NoError(t, err)
			alt := merkle.LeafHash([]byte("second"))
			fork := signedLDPCheckpoint(t, r.f, 5, merkle.NodeHash(p, alt))
			require.ErrorIs(t, v.CheckLDPTargets(t.Context(), fork, e.Log.LDP), ErrDivergence)
			frozen := checkJournalPair(t, r.capture(t)).logState(1)
			require.Equal(t, uint64(5), frozen.Conflict.Size)
			require.Empty(t, frozen.Additional)
			third := merkle.LeafHash([]byte("third"))
			thirdVote := signedLDPCheckpoint(t, r.f, 5, merkle.NodeHash(p, third))
			require.ErrorIs(t, v.CheckLDPTargets(t.Context(), thirdVote, nil), ErrDivergence)
			enriched := checkJournalPair(t, r.capture(t)).logState(1)
			require.Equal(t, frozen.Conflict, enriched.Conflict)
			require.NotEmpty(t, enriched.Additional)
			hp, err := r.entries.ConsistencyProof(0, 3, 4)
			require.NoError(t, err)
			pn, err := r.entries.ConsistencyProof(0, 4, 5)
			require.NoError(t, err)
			proof := ConflictCertificateEvidenceV1{Evidence: e, ConflictPrefixProof: ConflictPrefixProof{
				Prefix: GenerationHead{Log: 1, Size: 4, Root: p}, Paths: [][]merkle.Hash{hp, pn, {alt}, {third}},
			}}
			r.coverFourth(t, &proof)
			r.decide(t, proof, der, proof.Prefix)
			require.Equal(t, proof.Prefix, checkJournalPair(t, r.capture(t)).logState(1).PMax)
			payload, approval, evidence := prepareJournalResolution(t, r, 7)
			prepared, err := r.store.PrepareLocalGeneration(t.Context(), payload, approval, evidence, time.Now())
			require.NoError(t, err)
			result, err := r.store.ApplyGeneration(t.Context(), prepared, time.Now())
			require.NoError(t, err)
			require.Equal(t, GenerationInstalled, result.Application)
			resumed := checkJournalPair(t, r.capture(t)).logState(1)
			require.False(t, resumed.frozen())
			require.Equal(t, uint64(7), resumed.Size)
			require.Len(t, resumed.Resolved, 1)
			require.Equal(t, enriched.pairs(), resumed.Resolved[0].Pairs)
			r.advance(t, sourceFiles, 7, 8)
			advanced := checkJournalPair(t, r.capture(t)).logState(1)
			require.Equal(t, resumed.Resolved, advanced.Resolved)
			r.reopen(t, false)
			require.Equal(t, advanced, checkJournalPair(t, r.capture(t)).logState(1))
		})
	}
}

func exerciseRecordReserve(t *testing.T, r *crossReader) {
	t.Helper()
	ctx := t.Context()
	r.doc.PolicyVersion++
	r.doc.MaxRevokedRanges = 2048
	r.install(t)
	r.advance(t, sourceFiles, 0, 3)
	maximum, err := r.doc.recordLimits(nil).viewCapacity(nil)
	require.NoError(t, err)
	pair := r.store.pair
	use, err := OpenGenerationForUse(ctx, pair.configuration.db, pair.anchor.db, r.doc.Instance, maximum)
	require.NoError(t, err)
	v, err := use.OpenVerifier(ctx, 1, r.crl, time.Now())
	require.NoError(t, err)
	first := checkJournalPair(t, r.capture(t)).logState(1)
	path, err := r.entries.ConsistencyProof(0, 3, 5)
	require.NoError(t, err)
	path[0] = merkle.LeafHash([]byte("changed third leaf"))
	different := merkle.NodeHash(merkle.NodeHash(path[2], merkle.NodeHash(path[0], path[1])), path[3])
	fork := r.f.signedSize(t, 1, 5, different)
	fork.PreviousConsistency = path
	require.ErrorIs(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, fork)), ErrDivergence)
	blocked := checkJournalPair(t, r.capture(t)).logState(1)
	first.Incomplete = true
	require.Equal(t, first, blocked)
	// A different log can still record a direct conflict before first use.
	other, err := use.OpenVerifier(ctx, 2, r.crl, time.Now())
	require.NoError(t, err)
	one := r.f.signedSize(t, 2, 1, merkle.LeafHash([]byte("left")))
	two := r.f.signedSize(t, 2, 1, merkle.LeafHash([]byte("right")))
	require.ErrorIs(t, other.CheckDistributionTargets(ctx, sourcePrivate, one, &two, time.Minute, 0), ErrDivergence)
	r.reopen(t, false)
	state := checkJournalPair(t, r.capture(t))
	require.Equal(t, blocked, state.logState(1))
	second := state.logState(2)
	require.Zero(t, second.Size)
	require.Equal(t, merkle.EmptyHash(), second.Root)
	require.False(t, second.Incomplete)
	require.Equal(t, uint64(1), second.Conflict.Size)
	for _, log := range []uint16{1, 2} {
		_, err := r.store.OpenVerifier(ctx, log, r.crl, time.Now())
		require.ErrorIs(t, err, ErrDivergence)
	}
}
