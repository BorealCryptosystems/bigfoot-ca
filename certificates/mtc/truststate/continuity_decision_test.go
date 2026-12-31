// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"crypto/x509"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func (r *crossReader) conflictProof(t *testing.T) (*GenerationVerifier, ConflictCertificateEvidenceV1) {
	t.Helper()
	return r.conflictAt(t, 3)
}

func (r *crossReader) conflictAt(t *testing.T, h uint64) (*GenerationVerifier, ConflictCertificateEvidenceV1) {
	t.Helper()
	r.advance(t, sourceFiles, 0, h)
	v := r.verifier(t)
	e := r.packet(t, v, sourceLDP, 0, 5, 0)
	p, err := r.entries.SubtreeHash(0, 4)
	require.NoError(t, err)
	alt := merkle.LeafHash([]byte("alternative"))
	fork := signedLDPCheckpoint(t, r.f, 5, merkle.NodeHash(p, alt))
	require.ErrorIs(t, v.CheckLDPTargets(t.Context(), fork, e.Log.LDP), ErrDivergence)
	toN, err := r.entries.ConsistencyProof(0, 4, 5)
	require.NoError(t, err)
	proof := ConflictCertificateEvidenceV1{Evidence: e, ConflictPrefixProof: ConflictPrefixProof{Prefix: GenerationHead{Log: 1, Size: 4, Root: p}, Paths: [][]merkle.Hash{toN, {alt}}}}
	if h != 5 {
		fromH, err := r.entries.ConsistencyProof(0, h, 4)
		require.NoError(t, err)
		proof.Paths = append([][]merkle.Hash{fromH}, proof.Paths...)
	}
	return v, proof
}

func exerciseConflictDecision(t *testing.T, fresh crossFactory) {
	for _, scenario := range []string{"prefix", "prefix-below-head", "prefix-equal-head", "prefix-leaf", "prefix-committed", "prefix-third", "prefix-crl", "prefix-policy"} {
		t.Run(scenario, func(t *testing.T) {
			r := fresh(t, 8)
			r.permitConflict(t, true)
			ctx := t.Context()
			var fourth []byte
			h := uint64(3)
			if scenario == "prefix-committed" {
				h = 5
			}
			if scenario == "prefix-leaf" || scenario == "prefix-committed" {
				fourth = r.fourthLeaf(t)
			}
			v, proof := r.conflictAt(t, h)
			initial, err := r.store.PendingConflict(ctx, 1)
			require.NoError(t, err)
			verify := func(input ConflictCertificateEvidenceV1, der []byte) (*ConflictCertificateResult, error) {
				raw, err := json.Marshal(input)
				require.NoError(t, err)
				result, err := r.store.VerifyConflictRelative(ctx, 1, r.crl, raw, der)
				if err == nil {
					require.True(t, result.Conflict)
					require.Equal(t, input.Prefix, result.Prefix)
				}
				return result, err
			}
			switch scenario {
			case "prefix-below-head", "prefix-equal-head":
				size := uint64(3)
				if scenario == "prefix-below-head" {
					size = 2
				}
				short := r.shortPrefix(t, proof, size)
				before := r.capture(t)
				bad := r.shortPrefix(t, proof, size)
				if size == 2 {
					bad.Paths[0][0][0] ^= 1
				} else {
					bad.Prefix.Root[0] ^= 1
				}
				leaf, err := verify(bad, r.f.relative)
				require.ErrorIs(t, err, ErrContinuityProof)
				require.Nil(t, leaf)
				require.Equal(t, before, r.capture(t))
				leaf, err = verify(short, r.f.relative)
				require.NoError(t, err)
				require.Equal(t, r.f.relative, leaf.Certificate.Raw)
				stored, err := r.store.PendingConflict(ctx, 1)
				require.NoError(t, err)
				require.Equal(t, initial, stored)
				require.Zero(t, stored.PMax)
				require.Equal(t, before, r.capture(t))
				return
			case "prefix-leaf", "prefix-committed":
				r.coverFourth(t, &proof)
				before := r.capture(t)
				if h == 5 {
					require.Equal(t, proof.Evidence.Log.Root, initial.Resume.Root)
					require.Equal(t, h, initial.Resume.Size)
					bad := proof
					bad.Paths = bad.Paths[:1]
					leaf, e := verify(bad, fourth)
					require.ErrorIs(t, e, ErrContinuityProof)
					require.Nil(t, leaf)
					require.Equal(t, before, r.capture(t))
					leaf, e = verify(proof, fourth)
					require.NoError(t, e)
					require.Equal(t, fourth, leaf.Certificate.Raw)
					after, e := r.store.PendingConflict(ctx, 1)
					require.NoError(t, e)
					require.Equal(t, initial, after)
					require.Zero(t, after.PMax)
					require.Equal(t, before, r.capture(t))
					return
				}
				leaf, e := verify(r.shortPrefix(t, proof, 3), fourth)
				require.ErrorIs(t, e, ErrContinuityProof)
				require.Nil(t, leaf)
				require.Equal(t, before, r.capture(t))
				leaf, e = verify(proof, fourth)
				require.NoError(t, e)
				require.Equal(t, fourth, leaf.Certificate.Raw)
				stored, e := r.store.PendingConflict(ctx, 1)
				require.NoError(t, e)
				initial.PMax = proof.Prefix
				require.Equal(t, initial, stored)
				return
			}
			if scenario == "prefix" {
				before, current, d, e := r.store.currentDocument(ctx, time.Now())
				require.NoError(t, e)
				now := time.Now()
				for _, expired := range []string{"crl", "generation"} {
					stale := *v
					if expired == "crl" {
						stale.crlExpires = now
					} else {
						stale.expires = now
					}
					leaf, deny := stale.checkConflictLeaf(ctx, before, current, d, proof, r.f.relative, now)
					require.ErrorIs(t, deny, ErrState)
					require.Nil(t, leaf)
					require.Equal(t, before, r.capture(t))
				}
				bad := proof
				bad.Paths = bad.Paths[:2]
				_, err := verify(bad, r.f.relative)
				require.ErrorIs(t, err, ErrContinuityProof)
				bad = proof
				bad.Evidence.Log.Subtrees = nil
				_, err = verify(bad, r.f.relative)
				require.Error(t, err)
				_, err = verify(proof, []byte{1})
				require.Error(t, err)
				same, err := r.store.PendingConflict(ctx, 1)
				require.NoError(t, err)
				require.Equal(t, initial, same)
				leaf, err := verify(proof, r.f.relative)
				require.NoError(t, err)
				require.Equal(t, r.f.relative, leaf.Certificate.Raw)
				stored, err := r.store.PendingConflict(ctx, 1)
				require.NoError(t, err)
				initial.PMax = proof.Prefix
				require.Equal(t, initial, stored)
				require.ErrorIs(t, v.Current(ctx, time.Now()), ErrDivergence)
				// Repeating with p = h cannot reduce the recorded obligation.
				proof.Prefix = initial.Resume
				proof.Paths = [][]merkle.Hash{append(slices.Clone(proof.Paths[0]), proof.Paths[1]...), append(slices.Clone(proof.Paths[0]), proof.Paths[2]...)}
				_, err = verify(proof, r.f.relative)
				require.NoError(t, err)
				stored, err = r.store.PendingConflict(ctx, 1)
				require.NoError(t, err)
				require.Equal(t, initial, stored)
				return
			}
			owner := r.store
			clone := *owner
			db := &observedGenerationDatabase{generationDatabase: owner.pair.anchor.db}
			clone.pair.anchor.db = db
			r.store = &clone
			defer func() { r.store = owner }()
			fired := false
			db.beforeUpdate = func() {
				db.beforeUpdate = nil
				fired = true
				switch scenario {
				case "prefix-third":
					third := signedLDPCheckpoint(t, r.f, 5, merkle.LeafHash([]byte("third")))
					require.ErrorIs(t, v.CheckLDPTargets(ctx, third, nil), ErrDivergence)
				case "prefix-crl":
					_, err := owner.RefreshGenerationCRL(ctx, v.security.Version, v.security.Digest, r.f.crl(t, 8, false), time.Now())
					require.NoError(t, err)
				case "prefix-policy":
					r.doc.PolicyVersion++
					r.install(t)
				}
			}
			leaf, err := verify(proof, r.f.relative)
			require.True(t, fired)
			require.Error(t, err)
			require.Nil(t, leaf)
			stored, err := owner.PendingConflict(ctx, 1)
			require.NoError(t, err)
			require.Zero(t, stored.PMax)
			require.Equal(t, initial.Resume, stored.Resume)
			if scenario == "prefix-third" {
				require.Len(t, stored.Additional, 1)
			} else {
				// A current capture cannot refresh the trust or CRL of a stale verifier.
				now := time.Now()
				before, current, d, e := owner.currentDocument(ctx, now)
				require.NoError(t, e)
				proof.Evidence.PolicyVersion = current.security.Version
				proof.Evidence.Digest = current.security.Digest
				result, e := v.checkConflictLeaf(ctx, before, current, d, proof, r.f.relative, now)
				if scenario == "prefix-crl" {
					require.ErrorIs(t, e, ErrGenerationCRLChanged)
				} else {
					require.ErrorIs(t, e, ErrGenerationChanged)
				}
				require.Nil(t, result)
				require.Equal(t, before, r.capture(t))
			}
		})
	}
}

// A.5 with a real certificate. The changed branch agrees on the first
// three leaves. It must not resolve the alarm after validation at size four.
func TestContinuityRecoveryApproval(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			exerciseSDKConflict(t, func(t *testing.T, size uint64) *crossReader { return newLocalCrossReader(t, size, driver) })
			t.Run("continuous", func(t *testing.T) { exerciseRecovery(t, newLocalCrossReader(t, 8, driver)) })
			t.Run("capacity", func(t *testing.T) { exerciseViewCapacity(t, newLocalCrossReader(t, 8, driver)) })
		})
	}
}
func exerciseRecovery(t *testing.T, r *crossReader) {
	t.Helper()
	ctx := t.Context()
	r.permitConflict(t, true)
	leaf := r.fourthLeaf(t)
	_, input := r.conflictProof(t)
	r.coverFourth(t, &input)
	r.logRecordSize(t, "before-pmax")
	now := time.Now()
	r.decide(t, input, leaf, input.Prefix)
	r.reopen(t, false)
	conflict, err := r.store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	require.Equal(t, input.Prefix, conflict.PMax)
	r.logRecordSize(t, "pmax")
	h := conflict.Resume
	// A later authenticated root at size five cannot discharge the old obligation.
	thirdPath, err := r.entries.ConsistencyProof(0, 3, 5)
	require.NoError(t, err)
	require.Len(t, thirdPath, 4)
	thirdPath[1] = merkle.LeafHash([]byte("G"))
	thirdPath[3] = merkle.LeafHash([]byte("H"))
	left, err := r.entries.SubtreeHash(0, 2)
	require.NoError(t, err)
	third := merkle.NodeHash(merkle.NodeHash(left, merkle.NodeHash(thirdPath[0], thirdPath[1])), thirdPath[3])
	require.True(t, merkle.VerifyConsistency(5, 0, 3, thirdPath, h.Root, third))
	r.doc.Distribution = sourceFiles
	r.doc.PolicyVersion++
	r.doc.Continuity.Sources = []string{sourceFiles}
	r.doc.LDP = nil
	r.doc.Public = nil
	r.doc.Resolution = &conflict
	attempt := func(e GenerationLogEvidence) (*PreparedGeneration, error) {
		conflict.Resume = GenerationHead{Log: 1, Size: e.Size, Root: e.Root}
		e.Subtrees = nil
		payload, approval, proof := localGenerationInput(t, r.doc, []GenerationLogEvidence{e}, now)
		return r.store.PrepareLocalGeneration(ctx, payload, approval, proof, now)
	}
	different := r.f.signedSize(t, 1, 5, third)
	different.PreviousConsistency = thirdPath
	_, err = attempt(different)
	require.ErrorIs(t, err, ErrDivergence)
	conflict, err = r.store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	require.Len(t, conflict.Additional, 1)
	require.Equal(t, h, conflict.Resume)
	require.Equal(t, input.Prefix, conflict.PMax)
	r.reopen(t, false)
	restored, err := r.store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	require.Equal(t, conflict, restored)
	_, err = attempt(different)
	require.ErrorIs(t, err, ErrContinuityProof)
	// The supplied compact proof is valid for ABCG -> ABCGH, but cannot
	// discharge ABCD -> ABCGH. The H3 consistency proof remains valid.
	wrongFourth := merkle.NodeHash(left, merkle.NodeHash(thirdPath[0], thirdPath[1]))
	wrongPart, err := merkle.BuildPartition([]uint64{0, 4, 5}, func(a, b uint64) (merkle.Hash, error) {
		if a == 0 && b == 4 {
			return wrongFourth, nil
		}
		if a == 4 && b == 5 {
			return thirdPath[3], nil
		}
		return r.entries.SubtreeHash(a, b)
	})
	require.NoError(t, err)
	require.NoError(t, wrongPart.Verify(4, wrongFourth, 5, third))
	different.Partition = &wrongPart
	_, err = attempt(different)
	require.ErrorIs(t, err, ErrContinuityProof)
	require.Equal(t, restored, r.pending(t))
	same := r.f.signedSize(t, 1, 3, h.Root)
	_, err = attempt(same)
	require.ErrorIs(t, err, ErrContinuityProof)
	good := r.f.signedSize(t, 1, 5, input.Evidence.Log.Root)
	part5, err := merkle.BuildPartition([]uint64{0, 4, 5}, r.entries.SubtreeHash)
	require.NoError(t, err)
	good.Partition = &part5
	good.PreviousConsistency, err = r.entries.ConsistencyProof(0, 3, 5)
	require.NoError(t, err)
	forged := r.f.signedSize(t, 1, 5, good.Root)
	forged.PreviousConsistency = good.PreviousConsistency
	forged.Cosigners[0].Note[0] ^= 1
	stable := r.capture(t)
	_, err = attempt(forged)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrDivergence)
	require.Equal(t, stable, r.capture(t))
	// An opinion valid under the installed window can still be too old
	// under the successor. Neither policy can substitute for the other.
	f := r.f
	f.now = f.now.Add(-60 * time.Second)
	older := f.signedSize(t, 1, 5, good.Root)
	older.PreviousConsistency = good.PreviousConsistency
	older.Partition = good.Partition
	_, err = attempt(older)
	require.NoError(t, err)
	r.doc.Continuity.MaxAgeSeconds = 15
	_, err = attempt(older)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrDivergence)
	require.Equal(t, stable, r.capture(t))
	r.doc.Continuity.MaxAgeSeconds = 120
	_, err = attempt(good)
	require.NoError(t, err)
	laterRoot, err := r.entries.SubtreeHash(0, 7)
	require.NoError(t, err)
	later := r.f.signedSize(t, 1, 7, laterRoot)
	later.PreviousConsistency, err = r.entries.ConsistencyProof(0, 3, 7)
	require.NoError(t, err)
	_, err = attempt(later)
	require.ErrorIs(t, err, ErrContinuityProof)
	part, err := merkle.BuildPartition([]uint64{0, 4, 7}, r.entries.SubtreeHash)
	require.NoError(t, err)
	later.Partition = &part
	prepared, err := attempt(later)
	require.NoError(t, err)
	_, err = r.store.ApplyGeneration(ctx, prepared, now)
	require.NoError(t, err)
	r.reopen(t, false)
	r.checkHead(t, 7)
	_, err = r.store.PendingConflict(ctx, 1)
	require.ErrorIs(t, err, ErrState)
}

// Both branches share the first four leaves and differ at the fifth.
func (r *crossReader) shortPrefix(t *testing.T, p ConflictCertificateEvidenceV1, size uint64) ConflictCertificateEvidenceV1 {
	t.Helper()
	root, err := r.entries.SubtreeHash(0, size)
	require.NoError(t, err)
	p.Prefix = GenerationHead{Log: 1, Size: size, Root: root}
	a, err := r.entries.ConsistencyProof(0, size, 5)
	require.NoError(t, err)
	b := slices.Clone(a)
	b[len(b)-1] = merkle.LeafHash([]byte("alternative"))
	p.Paths = [][]merkle.Hash{a, b}
	if size < 3 {
		h, err := r.entries.ConsistencyProof(0, size, 3)
		require.NoError(t, err)
		p.Paths = append([][]merkle.Hash{h}, p.Paths...)
	}
	return p
}

func (r *crossReader) fourthLeaf(t *testing.T) []byte {
	t.Helper()
	raw, err := x509.ParseCertificate(r.f.relative)
	require.NoError(t, err)
	first, err := certificate.EntryFromTBS(raw.RawTBSCertificate, nil)
	require.NoError(t, err)
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: r.f.now.Add(-time.Hour), NotAfter: r.f.now.Add(time.Hour),
		DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, raw.RawSubjectPublicKeyInfo, r.doc.Instance.CAID, 1, 3, r.doc.Limits)
	require.NoError(t, err)
	r.entries, err = merkle.NewTree([][]byte{first, {1}, {2}, entry, {4}, {5}, {6}, {7}}, 8)
	require.NoError(t, err)
	path, err := r.entries.InclusionProof(2, 4, 3)
	require.NoError(t, err)
	leaf, err := certificate.Assemble(tbs, merkle.Proof{Subtree: merkle.Interval{Start: 2, End: 4}, Inclusion: path}, r.doc.Limits)
	require.NoError(t, err)
	return leaf
}

func (r *crossReader) logRecordSize(t *testing.T, phase string) {
	t.Helper()
	c := r.capture(t)
	n := 0
	for _, domain := range []generationRaw{c.configuration, c.anchor} {
		for _, v := range domain {
			n += len(v)
		}
	}
	t.Logf("RECORD %s logical-bytes=%d", phase, n)
}

// Exercise a real bounded NoSQL reader. Reserve room for all authorized
// revocation ranges, both initial alarms and exactly one additional pair.
func exerciseViewCapacity(t *testing.T, r *crossReader) {
	t.Helper()
	ctx := t.Context()
	r.doc.PolicyVersion++
	r.doc.MaxRevokedRanges = 1024
	r.doc.Continuity.AllowConflictCertificate = new(true)
	r.install(t)
	der := r.fourthLeaf(t)
	_, p := r.conflictProof(t)
	r.logRecordSize(t, "frozen")
	original, err := r.store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	maximum, err := r.doc.recordLimits(nil).viewCapacity(nil)
	require.NoError(t, err)
	pair := r.store.pair
	use, err := OpenGenerationForUse(ctx, pair.configuration.db, pair.anchor.db, r.doc.Instance, maximum+conflictBytes)
	require.NoError(t, err)
	read := func() CheckpointResolution {
		c, err := r.store.PendingConflict(ctx, 1)
		require.NoError(t, err)
		return c
	}
	for i := byte(1); i <= 3; i++ {
		now := time.Now()
		_, current, doc, e := use.currentDocument(ctx, now)
		require.NoError(t, e)
		v, e := use.boundVerifier(current, doc, 1, r.crl, now)
		require.NoError(t, e)
		fifth := merkle.LeafHash([]byte{42, i})
		root := merkle.NodeHash(p.Prefix.Root, fifth)
		n := signedLDPCheckpoint(t, r.f, 5, root)
		require.ErrorIs(t, v.CheckLDPTargets(ctx, n, nil), ErrDivergence)
		stored := read()
		if i == 1 {
			require.Len(t, stored.Additional, 1)
			require.Equal(t, root, stored.Additional[0].Second)
			original.Additional = slices.Clone(stored.Additional)
			r.logRecordSize(t, "additional")
			// All three views contain D. The alarm is complete but the
			// capacity reserved for its third view leaves no room for P4.
			require.False(t, stored.Incomplete)
			require.Zero(t, stored.PMax)
			r.coverFourth(t, &p)
			p.Paths = append(p.Paths, []merkle.Hash{fifth})
			raw := conflictBytesForTest(t, p)
			before := r.capture(t)
			for _, extra := range []int{0, 39, 40} {
				bounded, openErr := OpenGenerationForUse(ctx, pair.configuration.db, pair.anchor.db, r.doc.Instance, maximum+conflictBytes+extra)
				require.NoError(t, openErr)
				out, verifyErr := bounded.VerifyConflictRelative(ctx, 1, r.crl, raw, der)
				if extra < 40 {
					require.ErrorIs(t, verifyErr, ErrLimit)
					require.Nil(t, out)
					require.Equal(t, before, r.capture(t))
					require.Zero(t, read().PMax)
					continue
				}
				require.NoError(t, verifyErr)
				require.True(t, out.Conflict)
				require.Equal(t, p.Prefix, out.Prefix)
				after := r.capture(t)
				domainBytes := func(domain generationRaw) int {
					size := 0
					for _, field := range domain {
						size += len(field)
					}
					return size
				}
				require.Equal(t, 40, domainBytes(after.configuration)-domainBytes(before.configuration))
				require.Equal(t, 40, domainBytes(after.anchor)-domainBytes(before.anchor))
				original.PMax = p.Prefix
				stored = read()
				use = bounded
			}
		} else {
			original.Incomplete = true
			r.logRecordSize(t, "incomplete")
		}
		require.Equal(t, original, stored)
	}
	r.reopen(t, false)
	require.Equal(t, original, read())
	now := time.Now()
	before, current, d, err := r.store.currentDocument(ctx, now)
	require.NoError(t, err)
	v, err := r.store.boundVerifier(current, d, 1, r.crl, now)
	require.NoError(t, err)
	leaf, err := v.checkConflictLeaf(ctx, before, current, d, p, r.f.relative, now)
	require.Nil(t, leaf)
	require.ErrorIs(t, err, ErrDivergence)
	r.doc.PolicyVersion++
	r.doc.Distribution = sourceFiles
	r.doc.Continuity.Sources = []string{sourceFiles}
	r.doc.LDP = nil
	r.doc.Public = nil
	r.doc.Resolution = &original
	resume := r.f.signedSize(t, 1, original.Resume.Size, original.Resume.Root)
	resume.Subtrees = nil
	payload, approval, raw := localGenerationInput(t, r.doc, []GenerationLogEvidence{resume}, r.f.now)
	prepared, err := r.store.PrepareLocalGeneration(ctx, payload, approval, raw, now)
	require.ErrorIs(t, err, ErrState)
	require.Nil(t, prepared)
	require.Equal(t, before, r.capture(t))
	r.reopen(t, false)
	require.Equal(t, original, read())
}

func (r *crossReader) permitConflict(t *testing.T, enabled bool) {
	t.Helper()
	r.doc.PolicyVersion++
	r.doc.Continuity.AllowConflictCertificate = &enabled
	r.install(t)
}

func (r *crossReader) coverFourth(t *testing.T, proof *ConflictCertificateEvidenceV1) {
	t.Helper()
	hash, e := r.entries.SubtreeHash(2, 4)
	require.NoError(t, e)
	path, e := r.entries.ConsistencyProof(2, 4, proof.Evidence.Log.Size)
	require.NoError(t, e)
	left, e := r.entries.SubtreeHash(0, 2)
	require.NoError(t, e)
	leftPath, e := r.entries.ConsistencyProof(0, 2, proof.Evidence.Log.Size)
	require.NoError(t, e)
	proof.Evidence.Landmark = certificate.GenericLandmark{Number: 1, Size: 4, ExpiresAt: r.f.now.Add(2 * time.Hour).Unix(),
		Subtrees: []certificate.GenericTrustedSubtree{{Start: 0, End: 2, Hash: left[:]}, {Start: 2, End: 4, Hash: hash[:]}}}
	proof.Evidence.Log.Subtrees = []GenerationSubtreeEvidence{{Landmark: 1, Start: 0, End: 2, Consistency: leftPath}, {Landmark: 1, Start: 2, End: 4, Consistency: path}}
}
