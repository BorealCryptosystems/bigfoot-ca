// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Only the producer fixture sees the trees. The two decisions consume
// signed checkpoints, one entry and logarithmic paths through the SDK.
func TestContinuityCommonPrefixBoundary(t *testing.T) {
	const h, p, n = 900000, 950000, 1000000
	r := newCrossFixtureCapacity(t, 8, n)
	r.driver = "bbolt"
	r.directory = t.TempDir()
	t.Cleanup(func() { r.shutdown(t) })
	r.reopen(t, true)
	r.install(t)
	r.permitConflict(t, true)
	raw, err := x509.ParseCertificate(r.f.relative)
	require.NoError(t, err)
	entries := make([][]byte, n)
	var leaves [2][]byte
	for i := range leaves {
		at := uint64(p - 1 + i)
		entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
			NotBefore: r.f.now.Add(-time.Hour), NotAfter: r.f.now.Add(time.Hour),
			DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, raw.RawSubjectPublicKeyInfo, r.doc.Instance.CAID, 1, at, r.doc.Limits)
		require.NoError(t, err)
		entries[at] = entry
		leaves[i], err = certificate.Assemble(tbs, merkle.Proof{Subtree: merkle.Interval{Start: at, End: at + 1}}, r.doc.Limits)
		require.NoError(t, err)
	}
	a, err := merkle.NewTree(entries, n)
	require.NoError(t, err)
	entries[p] = []byte("independent branch")
	b, err := merkle.NewTree(entries, n)
	require.NoError(t, err)
	r.entries = a
	r.advance(t, sourceFiles, 0, h)
	v := r.verifier(t)
	target := r.packet(t, v, sourceLDP, 0, n, 0)
	other := signedLDPCheckpoint(t, r.f, n, b.Root())
	require.ErrorIs(t, v.CheckLDPTargets(t.Context(), other, target.Log.LDP), ErrDivergence)
	prefix, err := a.SubtreeHash(0, p)
	require.NoError(t, err)
	path := func(tree *merkle.Tree, start, end, size uint64) []merkle.Hash {
		proof, e := tree.ConsistencyProof(start, end, size)
		require.NoError(t, e)
		require.LessOrEqual(t, len(proof), maxGenerationProofHashes)
		return proof
	}
	input := ConflictCertificateEvidenceV1{Evidence: target, ConflictPrefixProof: ConflictPrefixProof{
		Prefix: GenerationHead{Log: 1, Size: p, Root: prefix}, Paths: [][]merkle.Hash{path(a, 0, h, p), path(a, 0, p, n), path(b, 0, p, n)},
	}}
	for i, leaf := range leaves {
		start := uint64(p - 1 + i)
		hash, err := a.SubtreeHash(start, start+1)
		require.NoError(t, err)
		landmark := certificate.GenericLandmark{Number: 2, PreviousSize: start, Size: start + 1, ExpiresAt: r.f.now.Add(time.Hour).Unix(), Subtrees: []certificate.GenericTrustedSubtree{{Start: start, End: start + 1, Hash: hash[:]}}}
		input.Evidence.Landmark = landmark
		input.Evidence.Log.Subtrees = []GenerationSubtreeEvidence{{Landmark: 2, Start: start, End: start + 1, Consistency: path(a, start, start+1, n)}}
		_, err = certificate.ParseRepresentation(leaf, r.doc.Limits)
		require.NoError(t, err, "parse")
		pol, err := v.policyAt(time.Now())
		require.NoError(t, err)
		pol.Landmarks = []certificate.GenericLandmark{landmark}
		_, err = pol.SelectLandmark(start)
		require.NoError(t, err, "select")
		_, _, err = certificate.VerifyLandmarkRelativeWithPolicy(leaf, pol)
		require.NoError(t, err, "leaf and policy")
		if i == 0 {
			r.decide(t, input, leaf, input.Prefix)
		} else {
			out, err := r.store.VerifyConflictRelative(t.Context(), 1, r.crl, conflictBytesForTest(t, input), leaf)
			require.ErrorIs(t, err, ErrContinuityProof)
			require.Nil(t, out)
		}
	}
	r.reopen(t, false)
	restored := r.pending(t)
	require.Equal(t, input.Prefix, restored.PMax)
	require.Equal(t, uint64(h), restored.Resume.Size)
}
