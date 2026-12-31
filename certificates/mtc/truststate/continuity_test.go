// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"encoding/json"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func checkpointPacket(t *testing.T, v *GenerationVerifier, e GenerationLogEvidence) []byte {
	t.Helper()
	e.Subtrees = nil
	b, err := json.Marshal(GenerationLiveEvidenceV1{FormatVersion: 1, Instance: v.security.Identity, Source: "files", PolicyVersion: v.security.Version, Digest: v.security.Digest, Log: e})
	require.NoError(t, err)
	return b
}
func TestGenerationCheckpointContinuity(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
			d := f.document
			d.Logs = nil
			d.Continuity = &ContinuityPolicy{Sources: []string{"files", "c2sp-private"}, MaxAgeSeconds: 120, AllowBootstrap: true, AllowOlderCertificate: true}
			pair := openGenerationTestPair(t, driver)
			store, err := OpenGenerationForUpdate(ctx, pair.configuration.db, pair.anchor.db, d.Instance, 1<<20)
			require.NoError(t, err)
			approval := installUsageGeneration(t, store, d, nil, f.now)
			v, err := store.OpenVerifier(ctx, 1, nil, f.now)
			require.NoError(t, err)
			payload := checkpointPacket(t, v, f.evidence)
			require.NoError(t, v.PreviewCheckpoint(ctx, payload))
			heads, err := store.ExportGenerationHeads(ctx)
			require.NoError(t, err)
			require.Empty(t, heads.Heads)
			require.NoError(t, v.SubmitCheckpoint(ctx, payload))
			inspection, err := OpenGenerationForInspection(ctx, pair.configuration.db, pair.anchor.db, d.Instance, 1<<20)
			require.NoError(t, err)
			read, err := inspection.OpenVerifier(ctx, 1, nil, f.now)
			require.NoError(t, err)
			require.NoError(t, read.PreviewCheckpoint(ctx, payload))
			require.ErrorIs(t, read.SubmitCheckpoint(ctx, payload), ErrState)
			right := merkle.LeafHash([]byte("second"))
			full := merkle.NodeHash(f.evidence.Root, right)
			next := f.signedSize(t, 1, 2, full)
			require.ErrorIs(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, next)), ErrContinuityProof)
			next.PreviousConsistency = []merkle.Hash{right}
			next.Partition = &merkle.Partition{Version: 1, Cuts: []uint64{0, 1, 2}, Hashes: []merkle.Hash{f.evidence.Root, right}}
			require.ErrorIs(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, next)), ErrState)
			next.PreviousConsistency = nil
			require.NoError(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, next)))
			require.ErrorIs(t, v.SubmitCheckpoint(ctx, payload), ErrOlderCheckpoint)
			old := GenerationLiveEvidenceV1{FormatVersion: 1, Source: "c2sp-private", Instance: v.security.Identity, PolicyVersion: approval.PolicyVersion, Digest: approval.Digest, Landmark: f.document.Logs[0].Retained[0], Log: f.evidence}
			raw, err := json.Marshal(old)
			require.NoError(t, err)
			_, err = v.VerifyOlderRelative(ctx, raw, f.relative)
			require.ErrorIs(t, err, ErrContinuityProof)
			old.Log.PreviousConsistency = []merkle.Hash{right}
			raw, err = json.Marshal(old)
			require.NoError(t, err)
			_, err = v.VerifyOlderRelative(ctx, raw, f.relative)
			require.NoError(t, err)
			_, err = v.AcquireSubtree(ctx, raw, time.Hour, 0, time.Now())
			require.ErrorIs(t, err, ErrOlderCheckpoint)
			heads, err = store.ExportGenerationHeads(ctx)
			require.NoError(t, err)
			require.Equal(t, full, heads.Heads[0].Root)
			forged := f.signedSize(t, 1, 2, right)
			forged.Cosigners[0].Note[0] ^= 1
			require.ErrorIs(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, forged)), ErrState)
			require.NoError(t, v.Current(ctx, time.Now()))
			alarm := checkpointPacket(t, v, f.signedSize(t, 1, 2, right))
			require.ErrorIs(t, v.PreviewCheckpoint(ctx, alarm), ErrDivergence)
			require.NoError(t, v.Current(ctx, time.Now()))
			require.ErrorIs(t, v.SubmitCheckpoint(ctx, alarm), ErrDivergence)
			require.ErrorIs(t, read.Current(ctx, time.Now()), ErrDivergence)
			_, err = v.VerifyStandalone(ctx, f.standalone, time.Now())
			require.ErrorIs(t, err, ErrDivergence)
			_, err = v.AcquireSubtree(ctx, payload, time.Minute, 0, time.Now())
			require.ErrorIs(t, err, ErrDivergence)
			again, err := OpenGenerationForUse(ctx, pair.configuration.db, pair.anchor.db, d.Instance, 1<<20)
			require.NoError(t, err)
			_, err = again.OpenVerifier(ctx, 1, nil, time.Now())
			require.ErrorIs(t, err, ErrDivergence)
			_, err = again.OpenVerifier(ctx, 2, nil, time.Now())
			require.NoError(t, err)
			_, current, _, err := again.currentDocument(ctx, time.Now())
			require.NoError(t, err)
			require.Equal(t, HeadConflict{Size: 2, First: full, Second: right}, current.security.Heads[0].Conflict)
			d.PolicyVersion++
			d.Continuity = nil
			d.LogRange.First = 2
			installUsageGeneration(t, store, d, nil, f.now)
			d.PolicyVersion++
			d.LogRange.First = 1
			installUsageGeneration(t, store, d, nil, f.now)
			_, err = store.OpenVerifier(ctx, 1, nil, time.Now())
			require.ErrorIs(t, err, ErrDivergence)
			resolution, err := store.PendingConflict(ctx, 1)
			require.NoError(t, err)
			d.PolicyVersion++
			d.Continuity = &ContinuityPolicy{Sources: []string{"files"}, MaxAgeSeconds: 60}
			d.Resolution = &resolution
			resolution.Conflict.Second[0] ^= 1
			payload, ap, proof := localGenerationInput(t, d, nil, f.now)
			_, err = store.PrepareLocalGeneration(ctx, payload, ap, proof, f.now)
			require.ErrorIs(t, err, ErrState)
			resolution.Conflict.Second[0] ^= 1
			payload, ap, proof = localGenerationInput(t, d, nil, f.now)
			_, err = store.PrepareLocalGeneration(ctx, payload, ap, proof, f.now)
			require.ErrorIs(t, err, ErrContinuityProof)
			fresh := f.signedSize(t, 1, 2, full)
			fresh.Subtrees = nil
			payload, ap, proof = localGenerationInput(t, d, []GenerationLogEvidence{fresh}, f.now)
			_, err = store.PrepareLocalGeneration(ctx, payload, ap, proof, f.now)
			require.ErrorIs(t, err, ErrState)
			d.Resolution = nil
			installUsageGeneration(t, store, d, nil, f.now)
			d.PolicyVersion++
			d.Resolution = &resolution
			installUsageGeneration(t, store, d, []GenerationLogEvidence{fresh}, f.now)
			restored, err := store.OpenVerifier(ctx, 1, nil, time.Now())
			require.NoError(t, err)
			_, resume := restored.CapturedHead()
			require.Equal(t, resolution.Resume, resume)
			require.ErrorIs(t, v.Current(ctx, time.Now()), ErrGenerationChanged)
		})
	}
}

func TestGenerationWitnessAndPredecessorAreIndependent(t *testing.T) {
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	f.document.Continuity = &ContinuityPolicy{Sources: []string{"files"}, MaxAgeSeconds: 60, AllowBootstrap: true}
	r := merkle.LeafHash([]byte("two"))
	s := merkle.LeafHash([]byte("three"))
	n := merkle.NodeHash(f.evidence.Root, r)
	witness := f.signedSize(t, 1, 3, merkle.NodeHash(n, s))
	witness.Subtrees = nil
	witness.Size = 2
	witness.Root = n
	previous := generationHead{Log: 1, Size: 1, Root: f.evidence.Root}
	verify := func() (generationHead, error) {
		fresh := f.document.freshness("files")
		return verifyGenerationLogEvidenceAt(t.Context(), f.document, GenerationLog{Number: 1}, witness, &previous, f.now, false, &fresh)
	}
	_, err := verify()
	require.Error(t, err)
	for i := range witness.Cosigners {
		witness.Cosigners[i].Consistency = []merkle.Hash{s}
	}
	_, err = verify()
	require.ErrorIs(t, err, ErrContinuityProof)
	witness.PreviousConsistency = []merkle.Hash{r}
	admitted, err := verify()
	require.NoError(t, err)
	require.Equal(t, uint64(2), admitted.Size)
	require.Equal(t, n, admitted.Root)
}

func signedLDPCheckpoint(t *testing.T, f generationUsageFixture, n uint64, root merkle.Hash) ldp.Checkpoint {
	origin, err := certificate.LogOrigin(f.document.Instance.CAID, 1)
	require.NoError(t, err)
	c := ldp.Checkpoint{Size: n, Root: root}
	for i, key := range f.keys {
		id := f.document.Cosigners[i].ID
		name, err := certificate.Name(id)
		require.NoError(t, err)
		signer, err := cosign.NewSigner(name, key)
		require.NoError(t, err)
		sig, err := signer.Sign(origin, uint64(f.now.Unix()), 0, n, root)
		require.NoError(t, err)
		c.Signatures = append(c.Signatures, ldp.TimedCosignature{ID: id, Timestamp: sig.Timestamp, Signature: sig.Bytes})
	}
	return c
}

func TestGenerationCheckpointConflictAboveHead(t *testing.T) {
	ctx := t.Context()
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	d := f.document
	d.Logs = nil
	d.Continuity = &ContinuityPolicy{Sources: []string{"files", "ldp-amendment-v3"}, MaxAgeSeconds: 60, AllowBootstrap: true}
	d.LDP = checkpointRetrievalPolicy()
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(ctx, pair.configuration.db, pair.anchor.db, d.Instance, 1<<20)
	require.NoError(t, err)
	installUsageGeneration(t, store, d, nil, f.now)
	v, err := store.OpenVerifier(ctx, 1, nil, f.now)
	require.NoError(t, err)
	a := signedLDPCheckpoint(t, f, 7, f.evidence.Root)
	b := signedLDPCheckpoint(t, f, 7, merkle.LeafHash([]byte("fork")))
	opinion, err := v.ObserveLDPTarget(ctx, a, nil)
	require.NoError(t, err)
	second, err := store.OpenVerifier(ctx, 1, nil, f.now)
	require.NoError(t, err)
	_, err = second.ObserveLDPTarget(ctx, b, opinion)
	require.ErrorIs(t, err, ErrState)
	_, err = v.ObserveLDPTarget(ctx, b, &LDPObservation{})
	require.ErrorIs(t, err, ErrState)
	require.NoError(t, v.CheckLDPTargets(ctx, a, nil))
	b.Signatures[1].Signature[0] ^= 1
	rejected, err := v.ObserveLDPTarget(ctx, b, opinion)
	require.Error(t, err)
	require.Nil(t, rejected)
	require.Error(t, v.CheckLDPTargets(ctx, b, &a))
	require.NoError(t, v.Current(ctx, time.Now()))
	b.Signatures[1].Signature[0] ^= 1
	require.ErrorIs(t, v.CheckLDPTargets(ctx, b, &a), ErrDivergence)
	require.ErrorIs(t, v.Current(ctx, time.Now()), ErrDivergence)
}

func TestGenerationClockedBootstrap(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
			f.document.Continuity = &ContinuityPolicy{Sources: []string{"files"}, AllowBootstrap: true, MaxAgeSeconds: 120}
			pair := openGenerationTestPair(t, driver)
			for _, domain := range []generationDomain{pair.configuration, pair.anchor} {
				require.NoError(t, domain.db.DeleteTable(generationTable))
			}
			store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
			require.NoError(t, err)
			installUsageGeneration(t, store, f.document, []GenerationLogEvidence{f.evidence}, f.now)
			view, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
			require.NoError(t, err)
			_, h := view.CapturedHead()
			require.Equal(t, f.evidence.Root, h.Root)
		})
	}
}

func checkpointRetrievalPolicy() *ldp.RetrievalPolicy {
	return &ldp.RetrievalPolicy{ExperimentalOID: "1.3.6.1.4.1.64829.2.99", AllowedBaseURIs: []string{"https://ldp.example.test/1/ldp"}, AllowedCIDRs: []string{"192.0.2.0/24"}, MaxURIBytes: 2048, MaxResponseBytes: 1 << 20, MaxLandmarkBytes: 1 << 16, MaxActiveLandmarks: 256, MaxProofs: 4, MaxHashesPerProof: 96, MaxSignatures: 2, TimeoutSeconds: 30, MaxCheckpointAgeSeconds: 3600}
}

func TestDistributionStatementsDivergence(t *testing.T) {
	for _, source := range []string{sourcePublic, sourcePrivate} {
		t.Run(source+"-aged-during-comparison", func(t *testing.T) {
			r := newQuorumReader(t, 2)
			v := r.verifier(t)
			a := r.packet(t, v, source, 0, 2, 120*time.Second).Log
			b := r.f.signedSize(t, 1, 2, merkle.LeafHash([]byte("fork")))
			// Both sets are well formed. Simulate the last instant of the
			// initial check; the first note is now too old for a new operation.
			f := r.f
			f.now = f.now.Add(-time.Second)
			b = f.signedSize(t, 1, 2, b.Root)
			seen := v.DistributionObservation()
			seen.at = r.f.now.Add(-time.Nanosecond)
			require.ErrorIs(t, v.CheckDistributionTargets(t.Context(), source, a, &b, 120*time.Second, 0), ErrState)
			require.NoError(t, v.Current(t.Context(), time.Now()))
			require.ErrorIs(t, seen.Check(t.Context(), source, a, &b, 120*time.Second, 0), ErrDivergence)
			r.reopen(t, false)
			alarm, e := r.store.PendingConflict(t.Context(), 1)
			require.NoError(t, e)
			require.Equal(t, a.Root, alarm.Conflict.Second)
			require.Equal(t, b.Root, alarm.Conflict.First)
		})
	}
	ctx := t.Context()
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	d := f.document
	d.Logs = nil
	d.Continuity = &ContinuityPolicy{Sources: []string{"files", "c2sp-private"}, MaxAgeSeconds: 60, AllowBootstrap: true}
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(ctx, pair.configuration.db, pair.anchor.db, d.Instance, 1<<20)
	require.NoError(t, err)
	installUsageGeneration(t, store, d, nil, f.now)
	v, err := store.OpenVerifier(ctx, 1, nil, f.now)
	require.NoError(t, err)
	a := f.signedSize(t, 1, 7, merkle.LeafHash([]byte("first")))
	b := f.signedSize(t, 1, 7, merkle.LeafHash([]byte("second")))
	check := func() error { return v.CheckDistributionTargets(ctx, "c2sp-private", a, &b, time.Minute, 0) }
	b.Cosigners[0].Note[0] ^= 1
	require.ErrorIs(t, check(), ErrState)
	require.NoError(t, v.Current(ctx, time.Now()))
	b.Cosigners[0].Note[0] ^= 1
	require.ErrorIs(t, check(), ErrDivergence)
	require.ErrorIs(t, v.Current(ctx, time.Now()), ErrDivergence)
}

func TestContinuityRestoreOneDomain(t *testing.T) {
	ctx := t.Context()
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	d := f.document
	d.Logs = nil
	d.Continuity = &ContinuityPolicy{Sources: []string{"files"}, MaxAgeSeconds: 60, AllowBootstrap: true}
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(ctx, pair.configuration.db, pair.anchor.db, d.Instance, 1<<20)
	require.NoError(t, err)
	installUsageGeneration(t, store, d, nil, f.now)
	v, err := store.OpenVerifier(ctx, 1, nil, f.now)
	require.NoError(t, err)
	before, err := store.pair.capture(ctx)
	require.NoError(t, err)
	require.NoError(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, f.evidence)))
	after, err := store.pair.capture(ctx)
	require.NoError(t, err)
	// Reinstall a genuine old row through the NoSQL boundary. No driver handle.
	key := generationKeys[generationSecurityField]
	for _, anchor := range []bool{false, true} {
		db, old, current := pair.configuration.db, before.configuration, after.configuration
		if anchor {
			db, old, current = pair.anchor.db, before.anchor, after.anchor
		}
		require.NoError(t, db.Set(generationTable, key, old[generationSecurityField]))
		_, err = store.ReadGeneration(ctx, time.Now())
		if anchor {
			require.ErrorIs(t, err, ErrRollback)
		} else {
			require.ErrorIs(t, err, ErrGenerationIncomplete)
		}
		require.Error(t, v.Current(ctx, time.Now()))
		require.NoError(t, db.Set(generationTable, key, current[generationSecurityField]))
		require.NoError(t, v.Current(ctx, time.Now()))
	}
	require.NoError(t, pair.anchor.db.DeleteTable(generationTable))
	_, err = store.ReadGeneration(ctx, time.Now())
	require.ErrorIs(t, err, ErrState)
	_, err = store.OpenVerifier(ctx, 1, nil, time.Now())
	require.ErrorIs(t, err, ErrState)
}
func TestDivergenceExpiredAtCommit(t *testing.T) {
	ctx := t.Context()
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	d := f.document
	d.Logs = nil
	d.Continuity = &ContinuityPolicy{Sources: []string{"files"}, MaxAgeSeconds: 3, AllowBootstrap: true}
	pair := openGenerationTestPair(t, "bbolt")
	db := &observedGenerationDatabase{generationDatabase: pair.anchor.db}
	store, err := OpenGenerationForUpdate(ctx, pair.configuration.db, db, d.Instance, 1<<20)
	require.NoError(t, err)
	installUsageGeneration(t, store, d, nil, f.now)
	v, err := store.OpenVerifier(ctx, 1, nil, f.now)
	require.NoError(t, err)
	require.NoError(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, f.evidence)))
	db.beforeUpdate = func() { time.Sleep(time.Until(f.now.Add(3*time.Second + time.Millisecond))) }
	other := f.signedSize(t, 1, 1, merkle.LeafHash([]byte("other")))
	err = v.SubmitCheckpoint(ctx, checkpointPacket(t, v, other))
	require.ErrorIs(t, err, ErrDivergence)
	require.ErrorIs(t, err, ErrValidationExpired)
	// Expiry bars acceptance but does not erase an authenticated conflict.
	alarm, err := store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	require.Equal(t, other.Root, alarm.Conflict.Second)
	_, err = store.OpenVerifier(ctx, 1, nil, time.Now())
	require.ErrorIs(t, err, ErrDivergence)
}
