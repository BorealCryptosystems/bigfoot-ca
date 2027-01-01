// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"crypto/x509"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func TestContinuityDelegationRequiresTarget(t *testing.T) {
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	d := f.document
	d.Distribution = "trusted-update"
	d.Validation = GenerationValidation{Mode: "delegated", Origin: "https://update.example.test", Role: "subtree-validation-authority"}
	d.Continuity = &ContinuityPolicy{Sources: []string{"trusted-update"}, MaxAgeSeconds: 120, AllowBootstrap: true}
	_, err := EncodeTrustGenerationV1(d, f.now, 1<<20)
	require.Error(t, err, "the approved document must identify the exact validation target")
}

func TestContinuityReadTime(t *testing.T) {
	for _, tc := range []string{"standalone", "relative", "lifecycle-landmark", "announcement", "crl"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				pair := openGenerationTestPair(t, "bbolt")
				f := newGenerationUsageFixtureAt(t, time.Now().UTC())
				f.document.Continuity = &ContinuityPolicy{Sources: []string{"files"}, MaxAgeSeconds: 120, AllowBootstrap: true}
				var crl []byte
				if tc == "crl" {
					f.document.Revocation = "crl"
					f.document.MaxCRLBytes, f.document.MaxCRLEntries = 1<<20, 10
					crl = f.crl(t, 1, false)
				}
				writer, err := OpenGenerationForUpdate(ctx, pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
				require.NoError(t, err)
				approval := installUsageGeneration(t, writer, f.document, []GenerationLogEvidence{f.evidence}, f.now)
				if crl != nil {
					_, err = writer.RefreshGenerationCRL(ctx, approval.PolicyVersion, approval.Digest, crl, f.now)
					require.NoError(t, err)
				}
				store, err := OpenGenerationForInspection(ctx, pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
				require.NoError(t, err)
				v, err := store.OpenVerifier(ctx, 1, crl, f.now)
				require.NoError(t, err)
				before, err := writer.pair.capture(ctx)
				require.NoError(t, err)
				delay := 31 * time.Second
				if tc == "lifecycle-landmark" || tc == "announcement" {
					delay = time.Minute
				}
				if tc == "crl" {
					delay = 2 * time.Minute
				}
				reads := 0
				store.pair.anchor.db = &captureInterleavingDB{generationDatabase: store.pair.anchor.db, beforeFirstPage: func() {
					reads++
					if reads == 2 {
						time.Sleep(delay)
					}
				}}
				switch tc {
				case "standalone":
					_, err = v.VerifyStandalone(ctx, f.standalone, f.now)
				case "relative":
					_, _, err = v.VerifyLandmarkRelative(ctx, f.relative, f.now)
				case "lifecycle-landmark":
					_, err = v.VerifyStandaloneForLifecycle(ctx, f.standalone, f.now)
				case "announcement":
					list, e := v.RetainedLandmarks(ctx, f.now)
					err = e
					require.Empty(t, list)
				case "crl":
					_, err = v.CurrentPolicy(ctx, f.now)
				}
				require.GreaterOrEqual(t, reads, 2)
				if tc != "announcement" {
					require.Error(t, err, "expiry before read completion")
				}
				after, err := writer.pair.capture(ctx)
				require.NoError(t, err)
				require.Equal(t, before, after)
			})
		})
	}
}

// Use a real fifth certificate E, with a cosigned [4,5) representation
// and a relative one. The conflicting branch shares only the first four
// leaves, so neither encoding may remain usable via a cached handle.
func TestContinuityCachedFifthEntry(t *testing.T) {
	ctx := t.Context()
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	d := cloneGenerationDocument(t, f.document)
	d.Logs = nil
	d.Continuity = &ContinuityPolicy{Sources: []string{"files", sourcePrivate}, AllowBootstrap: true, MaxAgeSeconds: 120, AllowConflictCertificate: new(true)}
	r := &crossReader{f: f, doc: d, directory: t.TempDir(), driver: "bbolt"}
	t.Cleanup(func() { r.shutdown(t) })
	r.reopen(t, true)
	installUsageGeneration(t, r.store, r.doc, nil, r.f.now)
	old, err := x509.ParseCertificate(r.f.relative)
	require.NoError(t, err)
	a, err := certificate.EntryFromTBS(old.RawTBSCertificate, nil)
	require.NoError(t, err)
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: r.f.now.Add(-time.Minute), NotAfter: r.f.now.Add(30 * time.Second),
		DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, old.RawSubjectPublicKeyInfo, r.doc.Instance.CAID, 1, 4, r.doc.Limits)
	require.NoError(t, err)
	r.entries, err = merkle.NewTree([][]byte{a, {1}, {2}, {3}, entry, {5}}, 6)
	require.NoError(t, err)
	hash := merkle.LeafHash(entry)
	proof := merkle.Proof{Subtree: merkle.Interval{Start: 4, End: 5}}
	relative, err := certificate.Assemble(tbs, proof, r.doc.Limits)
	require.NoError(t, err)
	origin, err := certificate.LogOrigin(r.doc.Instance.CAID, 1)
	require.NoError(t, err)
	for i, k := range r.f.keys {
		id := r.doc.Cosigners[i].ID
		name, err := certificate.Name(id)
		require.NoError(t, err)
		signer, err := cosign.NewSigner(name, k)
		require.NoError(t, err)
		sig, err := signer.Sign(origin, 0, 4, 5, hash)
		require.NoError(t, err)
		proof.Signatures = append(proof.Signatures, merkle.Cosignature{ID: id, Signature: sig.Bytes})
	}
	standalone, err := certificate.Assemble(tbs, proof, r.doc.Limits)
	require.NoError(t, err)
	outside, err := r.f.document.policyForLog(1, time.Now())
	require.NoError(t, err)
	outside.Landmarks = nil
	full, err := certificate.ParseGenericSource(standalone, outside)
	require.NoError(t, err)
	require.Equal(t, hash, full.Root)
	require.Equal(t, proof.Subtree, full.Interval)
	_, err = certificate.VerifyStandaloneWithPolicy(standalone, outside)
	require.NoError(t, err)
	v := r.verifier(t)
	strict, err := v.CurrentPolicy(ctx, time.Now())
	require.NoError(t, err)
	_, err = certificate.ParseGenericSource(standalone, strict)
	require.NoError(t, err)
	unrelated := r.packet(t, v, sourcePrivate, 0, 5, 0)
	cache, err := v.AcquireSubtree(ctx, crossBytes(t, unrelated), time.Minute, 0, time.Now())
	require.NoError(t, err)
	_, err = cache.VerifyStandalone(ctx, standalone, time.Now())
	require.ErrorIs(t, err, certificate.ErrCertificate)
	v = r.verifier(t)
	valid := r.packet(t, v, sourcePrivate, 0, 5, 0)
	valid.Landmark = certificate.GenericLandmark{Number: 2, PreviousSize: 4, Size: 5, ExpiresAt: r.f.now.Add(time.Minute).Unix(), Subtrees: []certificate.GenericTrustedSubtree{{Start: 4, End: 5, Hash: hash[:]}}}
	path, err := r.entries.ConsistencyProof(4, 5, 5)
	require.NoError(t, err)
	valid.Log.Subtrees = []GenerationSubtreeEvidence{{Landmark: 2, Start: 4, End: 5, Consistency: path}}
	cache, err = v.AcquireSubtree(ctx, crossBytes(t, valid), time.Minute, 0, time.Now())
	require.NoError(t, err)
	_, err = cache.VerifyStandalone(ctx, standalone, time.Now())
	require.NoError(t, err)
	_, err = cache.VerifyRelative(ctx, relative, time.Now())
	require.NoError(t, err)
	prefix, err := r.entries.SubtreeHash(0, 4)
	require.NoError(t, err)
	alt := merkle.NodeHash(prefix, merkle.LeafHash([]byte("F")))
	fork := r.f.signedSize(t, 1, 5, alt)
	fork.Subtrees = nil
	require.ErrorIs(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, fork)), ErrDivergence)
	pending := r.pending(t)
	for _, verify := range []func() error{
		func() error { _, err := cache.VerifyStandalone(ctx, standalone, time.Now()); return err },
		func() error { _, err := cache.VerifyRelative(ctx, relative, time.Now()); return err },
		func() error { _, err := cache.VerifyRelativeForLifecycle(ctx, relative, time.Now()); return err },
		func() error { _, err := v.VerifyStandalone(ctx, standalone, time.Now()); return err },
		func() error { _, _, err := v.VerifyLandmarkRelative(ctx, relative, time.Now()); return err },
		func() error { _, err := v.RetainedLandmarks(ctx, time.Now()); return err },
	} {
		require.ErrorIs(t, verify(), ErrDivergence)
	}
	require.Equal(t, pending, r.pending(t))
	update := r.packet(t, v, sourcePrivate, 5, 6, 0)
	_, err = v.AcquireSubtree(ctx, crossBytes(t, update), time.Minute, 0, time.Now())
	require.ErrorIs(t, err, ErrDivergence)
	_, err = certificate.VerifyStandaloneWithPolicy(standalone, outside)
	require.NoError(t, err)
	r.reopen(t, false)
	heads, err := r.store.ExportGenerationHeads(ctx)
	require.NoError(t, err)
	require.Equal(t, valid.Log.Root, heads.Heads[0].Root)
	require.Equal(t, uint64(5), heads.Heads[0].Size)
	_, err = r.store.OpenVerifier(ctx, 1, r.crl, time.Now())
	require.ErrorIs(t, err, ErrDivergence)
}
