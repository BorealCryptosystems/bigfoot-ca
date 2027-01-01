// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func liveGenerationBytes(t *testing.T, f generationUsageFixture, approval TrustTransitionApproval, landmark certificate.GenericLandmark, evidence GenerationLogEvidence) []byte {
	t.Helper()
	identity, err := f.document.Instance.Identity()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(GenerationLiveEvidenceV1{FormatVersion: 1, Instance: identity,
		PolicyVersion: approval.PolicyVersion, Digest: approval.Digest, Landmark: landmark, Log: evidence})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestGenerationLiveAcquisitionFullQuorumAndHeads(t *testing.T) {
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	landmark := f.document.Logs[0].Retained[0]
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	f.keys = append(f.keys, key)
	f.document.Cosigners = append(f.document.Cosigners, GenerationCosigner{ID: []byte{3}, Role: "witness",
		Algorithm: "ML-DSA-44", Public: key.Public().(*mldsa.PublicKey).Bytes(), Required: true})
	f.document.MinimumValid = 3
	f.document.Limits.MaxCosignatures = 3
	f.document.Distribution, f.document.Logs = "c2sp-private", nil
	f.evidence = f.signedEvidence(t, 1, f.evidence.Root)
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := installUsageGeneration(t, store, f.document, nil, f.now)
	view, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	missing := f.evidence
	missing.Cosigners = missing.Cosigners[:2]
	if _, err := view.AcquireSubtree(t.Context(), liveGenerationBytes(t, f, approval, landmark, missing), time.Minute, 0, f.now); err == nil {
		t.Fatal("CA+mirror silently replaced the full quorum")
	}
	proof := liveGenerationBytes(t, f, approval, landmark, f.evidence)
	live, err := view.AcquireSubtree(t.Context(), proof, time.Minute, 0, f.now)
	if err != nil {
		t.Fatal("full live quorum", err)
	}
	proof[0] ^= 1
	if _, err := live.VerifyRelative(t.Context(), f.relative, f.now); err != nil {
		t.Fatal("real relative certificate", err)
	}
	if _, err := live.VerifyStandalone(t.Context(), f.standalone, f.now); err != nil {
		t.Fatal("matching live root", err)
	}
	if _, err := live.VerifyRelative(t.Context(), f.relative, f.now.Add(45*time.Second)); err == nil {
		t.Fatal("expired leaf accepted")
	}
	if _, err := live.VerifyRelativeForLifecycle(t.Context(), f.relative, f.now.Add(45*time.Second)); err != nil {
		t.Fatal("lifecycle did not defer expiry alone", err)
	}
	if number, _, err := live.Landmark(t.Context(), f.now); err != nil || number != 1 {
		t.Fatal("live descriptor", err)
	}
	if err := live.Current(t.Context(), live.starts.Add(-time.Nanosecond)); !errors.Is(err, ErrValidationExpired) {
		t.Fatal("clock rollback kept a future live checkpoint", err)
	}
	if err := live.Current(t.Context(), f.now.Add(time.Minute)); err == nil {
		t.Fatal("live checkpoint freshness expired but handle survived")
	}
	if roots, err := view.RetainedLandmarks(t.Context(), f.now); err != nil || len(roots) != 0 {
		t.Fatal("ephemeral roots were announced as retained", err)
	}
	snapshot, err := store.ReadGeneration(t.Context(), f.now)
	if err != nil || len(snapshot.Document.Logs) != 0 || snapshot.Digest != approval.Digest {
		t.Fatal("live acquisition rewrote policy", err)
	}
	_, committed, _, err := store.currentDocument(t.Context(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	// Another log can advance without invalidating an otherwise current
	// verdict. Both advances are validated by the real signatures and paths.
	second, err := store.OpenVerifier(t.Context(), 2, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.AcquireSubtree(t.Context(), liveGenerationBytes(t, f, approval, landmark,
		f.signedEvidence(t, 2, f.evidence.Root)), time.Minute, 0, f.now); err != nil {
		t.Fatal(err)
	}
	if err := live.Current(t.Context(), f.now); err != nil {
		t.Fatal("independent head advance invalidated live verifier", err)
	}
	// Force the final comparison after the independent advance, even when
	// the concurrent test happens to finish the first reader's checks early.
	window := generationTimeWindow{start: f.now.Add(-time.Minute), end: f.now.Add(time.Minute)}
	if err := view.acceptSuccessor(t.Context(), committed.security, window); err != nil {
		t.Errorf("compatible successor with two heads: %v", err)
	}
	window.end = f.now.Add(-time.Second)
	if err := view.acceptSuccessor(t.Context(), committed.security, window); !errors.Is(err, ErrValidationExpired) {
		t.Errorf("successor clock check: %v", err)
	}
	if _, err := live.VerifyRelative(t.Context(), f.relative, f.now); err != nil {
		t.Errorf("relative certificate after independent advance: %v", err)
	}
	head, err := store.ExportGenerationHeads(t.Context())
	if err != nil || len(head.Heads) != 2 {
		t.Fatal("durable per-log heads", err)
	}
	before, err := store.pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := view.AcquireSubtree(t.Context(), liveGenerationBytes(t, f, approval, landmark, f.evidence), time.Minute, 0, f.now); err != nil {
		t.Fatal("same head with fresh proof", err)
	}
	after, err := store.pair.capture(t.Context())
	if err != nil || !equalGenerationRaw(before.configuration, after.configuration) || !equalGenerationRaw(before.anchor, after.anchor) {
		t.Fatal("same head changed durable records", err)
	}
	f.document.PolicyVersion++
	f.document.Distribution = "none"
	installUsageGeneration(t, store, f.document, nil, f.now)
	if err := live.Current(t.Context(), f.now); !errors.Is(err, ErrGenerationChanged) {
		t.Fatal("policy transition retained ephemeral trust", err)
	}
}

func TestGenerationLiveAcquisitionRefusals(t *testing.T) {
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	landmark := f.document.Logs[0].Retained[0]
	f.document.Logs, f.document.Distribution = nil, "c2sp-private"
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := installUsageGeneration(t, store, f.document, nil, f.now)
	view, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	valid := liveGenerationBytes(t, f, approval, landmark, f.evidence)
	for _, mutation := range []func(*GenerationLiveEvidenceV1){
		func(p *GenerationLiveEvidenceV1) { p.Instance[0] ^= 1 },
		func(p *GenerationLiveEvidenceV1) { p.Digest[0] ^= 1 },
		func(p *GenerationLiveEvidenceV1) { p.PolicyVersion++ },
		func(p *GenerationLiveEvidenceV1) { p.Log.Number = 2 },
		func(p *GenerationLiveEvidenceV1) { p.Log.Root[0] ^= 1 },
		func(p *GenerationLiveEvidenceV1) { p.Landmark.Subtrees[0].Hash[0] ^= 1 },
		func(p *GenerationLiveEvidenceV1) { p.Landmark.ExpiresAt = f.now.Unix() },
		func(p *GenerationLiveEvidenceV1) { p.Log.Subtrees = nil },
		func(p *GenerationLiveEvidenceV1) { p.Log.PreviousConsistency = []merkle.Hash{{1}} },
	} {
		var input GenerationLiveEvidenceV1
		if err := json.Unmarshal(valid, &input); err != nil {
			t.Fatal(err)
		}
		mutation(&input)
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := view.AcquireSubtree(t.Context(), data, time.Minute, 0, f.now); err == nil {
			t.Fatal("foreign or invalid evidence accepted")
		}
	}
	for _, offset := range []time.Duration{-2 * time.Minute, time.Minute} {
		wrongTime := f
		wrongTime.now = f.now.Add(offset)
		if _, err := view.AcquireSubtree(t.Context(), liveGenerationBytes(t, f, approval, landmark,
			wrongTime.signedEvidence(t, 1, f.evidence.Root)), time.Minute, 0, f.now); err == nil {
			t.Fatal("stale/future signed checkpoint accepted")
		}
	}
	inspection, err := OpenGenerationForInspection(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	readOnly, err := inspection.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readOnly.AcquireSubtree(t.Context(), valid, time.Minute, 0, f.now); err == nil {
		t.Fatal("inspection acquired a head")
	}
	after, err := store.pair.capture(t.Context())
	if err != nil || !equalGenerationRaw(before.configuration, after.configuration) || !equalGenerationRaw(before.anchor, after.anchor) {
		t.Fatal("refusal changed records", err)
	}
}

func TestGenerationLiveConcurrentConflictingHeads(t *testing.T) {
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	landmark := f.document.Logs[0].Retained[0]
	f.document.Logs, f.document.Distribution = nil, "c2sp-private"
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := installUsageGeneration(t, store, f.document, nil, f.now)
	view, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	inputs := [][]byte{liveGenerationBytes(t, f, approval, landmark, f.evidence)}
	otherRoot := merkle.LeafHash([]byte("different published log view"))
	landmark.Subtrees = []certificate.GenericTrustedSubtree{{Start: 0, End: 1, Hash: otherRoot[:]}}
	inputs = append(inputs, liveGenerationBytes(t, f, approval, landmark, f.signedEvidence(t, 1, otherRoot)))
	// Both acquisitions capture the same base before either real native write.
	var rendezvous sync.Mutex
	arrived := 0
	ready := make(chan struct{})
	store.pair.anchor.db = &observedGenerationDatabase{generationDatabase: store.pair.anchor.db, beforeUpdate: func() {
		rendezvous.Lock()
		arrived++
		n := arrived
		if n == 2 {
			close(ready)
		}
		rendezvous.Unlock()
		if n <= 2 {
			select {
			case <-ready:
			case <-t.Context().Done():
			}
		}
	}}
	start := make(chan struct{})
	results := make([]error, len(inputs))
	var wg sync.WaitGroup
	for i := range inputs {
		wg.Go(func() {
			<-start
			_, results[i] = view.AcquireSubtree(t.Context(), inputs[i], time.Minute, 0, f.now)
		})
	}
	close(start)
	wg.Wait()
	successes := 0
	for _, result := range results {
		if result == nil {
			successes++
		} else if !errors.Is(result, ErrHeadConflict) && !errors.Is(result, ErrRollback) {
			t.Fatal("lost conflict diagnostic", result)
		}
	}
	if successes != 1 {
		t.Fatal("conflicting views did not have one winner", results)
	}
	if _, err := store.ReadGeneration(t.Context(), f.now); err != nil {
		t.Fatal("winner did not leave a coherent generation", err)
	}
}

// A historical preliminary validation instant cannot bypass live wall-clock
// acceptance. The proof and policy are real; only their age is selected here.
func TestGenerationLiveRejectsHistoricalInstant(t *testing.T) {
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Add(-2*time.Hour).Truncate(time.Second))
	landmark := f.document.Logs[0].Retained[0]
	f.document.Logs, f.document.Distribution = nil, "c2sp-private"
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := installUsageGeneration(t, store, f.document, nil, f.now)
	view, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	live, err := view.AcquireSubtree(t.Context(), liveGenerationBytes(t, f, approval, landmark, f.evidence), time.Minute, 0, f.now)
	if !errors.Is(err, ErrValidationExpired) || live != nil {
		t.Fatal("historical instant admitted live result", err)
	}
	after, err := store.pair.capture(t.Context())
	if err != nil || !equalGenerationRaw(before.anchor, after.anchor) || !equalGenerationRaw(before.configuration, after.configuration) {
		t.Fatal("expired acquisition wrote", err)
	}
}

// This integration test uses the real clock and signed proof, then deliberately
// supplies an earlier valid instant to both verification entry points.
func TestGenerationLiveAcceptanceRejectsHistoricalInstant(t *testing.T) {
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	landmark := f.document.Logs[0].Retained[0]
	f.document.Logs, f.document.Distribution = nil, "c2sp-private"
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := installUsageGeneration(t, store, f.document, nil, f.now)
	view, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	live, err := view.AcquireSubtree(t.Context(), liveGenerationBytes(t, f, approval, landmark, f.evidence), 10*time.Second, 0, f.now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(time.Until(live.expires.Add(20 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if leaf, err := live.VerifyStandalone(t.Context(), f.standalone, f.now); leaf != nil || !errors.Is(err, ErrValidationExpired) {
		t.Fatal("expired live standalone", err)
	}
	if leaf, err := live.VerifyRelative(t.Context(), f.relative, f.now); leaf != nil || !errors.Is(err, ErrValidationExpired) {
		t.Fatal("expired live relative", err)
	}
	after, err := store.pair.capture(t.Context())
	if err != nil || !equalGenerationRaw(before.anchor, after.anchor) || !equalGenerationRaw(before.configuration, after.configuration) {
		t.Fatal("expired verification wrote", err)
	}
}
