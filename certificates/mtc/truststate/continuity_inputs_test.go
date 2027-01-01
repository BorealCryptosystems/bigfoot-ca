// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Publish log 2 through the same real stores just before log 1's compare.
// A stale writer must retry from the actual pair and preserve both changes.
func TestContinuityIndependentLogs(t *testing.T) {
	for _, action := range []string{"advance", "alarm"} {
		t.Run(action, func(t *testing.T) {
			ctx := t.Context()
			r := newCrossReader(t, 8)
			r.advance(t, sourceFiles, 0, 3)
			first := r.verifier(t)
			_, head := first.CapturedHead()
			second, err := r.store.OpenVerifier(ctx, 2, r.crl, time.Now())
			require.NoError(t, err)
			// Use a real three-leaf tree distinct from the first journal.
			tree, err := merkle.NewTree([][]byte{{10}, {20}, {30}}, 3)
			require.NoError(t, err)
			other := GenerationHead{Log: 2, Size: 3, Root: tree.Root()}
			otherPacket := checkpointPacket(t, second, r.f.signedSize(t, 2, other.Size, other.Root))
			updates := 0
			db := &observedGenerationDatabase{generationDatabase: first.store.pair.anchor.db}
			instrumented := *first.store
			first.store = &instrumented
			first.store.pair.anchor.db = db
			db.beforeUpdate = func() {
				updates++
				require.LessOrEqual(t, updates, 3)
				if updates == 1 {
					status, err := second.SubmitCheckpointWithResult(ctx, otherPacket)
					require.NoError(t, err)
					require.Equal(t, HeadAdvanced, status)
				}
			}
			var pending CheckpointResolution
			expected := head
			if action == "advance" {
				update := r.packet(t, first, sourceFiles, 3, 8, 0)
				status, err := first.SubmitCheckpointWithResult(ctx, crossBytes(t, update))
				require.NoError(t, err)
				require.Equal(t, HeadAdvanced, status)
				expected.Size, expected.Root = 8, r.entries.Root()
			} else {
				pending = CheckpointResolution{Resume: head, Conflict: HeadConflict{Size: head.Size, First: head.Root, Second: other.Root}}
				packet := checkpointPacket(t, first, r.f.signedSize(t, 1, head.Size, other.Root))
				status, err := first.SubmitCheckpointWithResult(ctx, packet)
				require.ErrorIs(t, err, ErrDivergence)
				require.Zero(t, status)
			}
			// Lost compare, publication against the re-read pair, final clocked acceptance.
			require.Equal(t, 3, updates)
			r.reopen(t, false)
			heads, err := r.store.ExportGenerationHeads(ctx)
			require.NoError(t, err)
			require.Equal(t, []GenerationHead{expected, other}, heads.Heads)
			if action == "alarm" {
				resolution, err := r.store.PendingConflict(ctx, 1)
				require.NoError(t, err)
				checkEqualAlarm(t, resolution.Conflict, head.Size, head.Root, other.Root)
				pending.Conflict = resolution.Conflict
				require.Equal(t, pending, resolution)
				_, err = r.store.OpenVerifier(ctx, 1, r.crl, time.Now())
				require.ErrorIs(t, err, ErrDivergence)
			} else {
				_, actual := r.verifier(t).CapturedHead()
				require.Equal(t, expected, actual)
			}
			unaffected, err := r.store.OpenVerifier(ctx, 2, r.crl, time.Now())
			require.NoError(t, err)
			_, actual := unaffected.CapturedHead()
			require.Equal(t, other, actual)
		})
	}
}

// Only the explicitly typed reference can update H. Published trust data,
// an independently valid standalone certificate and even a subtree rooted
// at offset zero cannot be interpreted as a checkpoint.
func TestContinuityReferenceOnly(t *testing.T) {
	ctx := t.Context()
	r := newCrossReader(t, 6)
	v := r.verifier(t)
	reference := r.packet(t, v, sourceFiles, 0, 3, 0)
	require.Equal(t, certificate.GenericLandmark{}, reference.Landmark)
	require.Empty(t, reference.Log.Subtrees)
	status, err := v.SubmitCheckpointWithResult(ctx, crossBytes(t, reference))
	require.NoError(t, err)
	require.Equal(t, HeadAdvanced, status)
	r.checkHead(t, 3)
	v = r.verifier(t)
	before := r.capture(t)
	reject := func(label string, input []byte) {
		t.Helper()
		status, err := v.SubmitCheckpointWithResult(ctx, input)
		require.Error(t, err, label)
		require.Zero(t, status, label)
		require.Equal(t, before, r.capture(t), label)
	}
	// Present the authenticated source interval both on its own and
	// inside an otherwise complete, newer file submission.
	offered := r.packet(t, v, sourcePrivate, 3, 6, 0)
	subtree := offered.Landmark.Subtrees[0]
	require.Zero(t, subtree.Start)
	require.Equal(t, uint64(1), subtree.End)
	raw, err := json.Marshal(subtree)
	require.NoError(t, err)
	reject("isolated-subtree", raw)
	offered.Source = sourceFiles
	reject("landmark-in-reference", crossBytes(t, offered))
	offered.Landmark = certificate.GenericLandmark{}
	reject("subtree-in-reference", crossBytes(t, offered))

	policy, err := EncodeTrustGenerationV1(r.doc, time.Now(), 1<<20)
	require.NoError(t, err)
	reject("trust-policy", policy)
	id, err := certificate.LandmarkTrustAnchorID(r.doc.Instance.CAID, 1, 1)
	require.NoError(t, err)
	list, err := json.Marshal([][]byte{id})
	require.NoError(t, err)
	reject("trust-anchor-list", list)
	reject("standalone-certificate", r.f.standalone)
	leaf, err := v.VerifyStandalone(ctx, r.f.standalone, time.Now())
	require.Error(t, err, "a quorum does not establish the missing link to the checkpoint")
	require.Nil(t, leaf)
	_, err = v.VerifyStandaloneForLifecycle(ctx, r.f.standalone, time.Now())
	require.Error(t, err)
	// An independent, generic MTC check accepts this quorum without a
	// retained subtree. It conveys no local continuity assurance.
	outside, err := r.f.document.policyForLog(1, time.Now())
	require.NoError(t, err)
	outside.Landmarks = nil
	leaf, err = certificate.VerifyStandaloneWithPolicy(r.f.standalone, outside)
	require.NoError(t, err)
	require.Equal(t, r.f.standalone, leaf.Raw)
	// A fresh acquisition authenticates the exact [0,1) root against H3.
	bound := r.packet(t, v, sourcePrivate, 0, 3, 0)
	live, err := v.AcquireSubtree(ctx, crossBytes(t, bound), time.Minute, 0, time.Now())
	require.NoError(t, err)
	leaf, err = live.VerifyStandalone(ctx, r.f.standalone, time.Now())
	require.NoError(t, err)
	require.Equal(t, r.f.standalone, leaf.Raw)
	require.Equal(t, before, r.capture(t))
	r.checkHead(t, 3)
	offered.Log.Subtrees = nil
	status, err = v.SubmitCheckpointWithResult(ctx, crossBytes(t, offered))
	require.NoError(t, err)
	require.Equal(t, HeadAdvanced, status)
	r.checkHead(t, 6)
}

func TestContinuityNilFreshness(t *testing.T) {
	d := TrustGenerationV1{}
	for _, source := range []string{sourceLDP, sourcePublic, sourcePrivate, sourceFiles, "trusted-update"} {
		f := d.freshness(source)
		require.Equal(t, generationCheckpointFreshness{}, f)
		now := time.Now()
		require.ErrorIs(t, f.include(uint64(now.Unix()), now), ErrState)
	}
}

// The first opinion alone can have a bad consistency proof. All
// authenticated views survive the operation, the policy change and reopen.
func TestContinuityAdditionalViews(t *testing.T) {
	for _, reason := range []string{"signature", "expired", "future", "quorum", "source", "digest", "version", "instance", "number"} {
		name := "reject-" + reason
		if reason == "expired" {
			name = "record-stale"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			r := newCrossReader(t, 8)
			v, _ := r.conflictProof(t)
			before := r.capture(t)
			initial, e := r.store.PendingConflict(ctx, 1)
			require.NoError(t, e)
			p := r.packet(t, v, sourceFiles, 0, 5, 0)
			f := r.f
			if reason == "expired" {
				f.now = f.now.Add(-time.Hour)
			}
			if reason == "future" {
				f.now = f.now.Add(time.Hour)
			}
			p.Log = f.signedSize(t, 1, 5, merkle.LeafHash([]byte("untrusted third root")))
			p.Log.Subtrees = nil
			switch reason {
			case "signature":
				p.Log.Cosigners[0].Note[0] ^= 1
			case "quorum":
				p.Log.Cosigners = p.Log.Cosigners[:1]
			case "source":
				p.Source = "unapproved"
			case "digest":
				p.Digest[0] ^= 1
			case "version":
				p.PolicyVersion++
			case "instance":
				p.Instance[0] ^= 1
			case "number":
				p.Log.Number++
			}
			require.ErrorIs(t, v.SubmitCheckpoint(ctx, crossBytes(t, p)), ErrDivergence)
			if reason == "expired" {
				r.reopen(t, false)
				updated := r.pending(t)
				require.False(t, initial.matches(generationHead{Conflict: updated.Conflict, Additional: updated.Additional}))
				require.Equal(t, initial.Resume, updated.Resume)
				require.Equal(t, initial.Conflict, updated.Conflict)
				require.Len(t, updated.Additional, 1)
				require.Equal(t, p.Log.Root, updated.Additional[0].Second)
				return
			}
			require.Equal(t, before, r.capture(t))
			r.reopen(t, false)
			unchanged, e := r.store.PendingConflict(ctx, 1)
			require.NoError(t, e)
			require.Equal(t, initial, unchanged)
		})
	}
	t.Run("files-reference-only-after-restart", func(t *testing.T) {
		ctx := t.Context()
		r := newCrossReader(t, 8)
		_, _ = r.conflictProof(t)
		r.reopen(t, false)
		old, e := r.store.PendingConflict(ctx, 1)
		require.NoError(t, e)
		r.doc.Distribution = sourceFiles
		r.doc.Continuity.Sources = []string{sourceFiles}
		r.doc.LDP = nil
		r.doc.Public = nil
		r.doc.PolicyVersion++
		r.doc.Logs = nil
		root := merkle.LeafHash([]byte("reference only"))
		item := r.f.signedSize(t, 1, 5, root)
		item.Subtrees = nil
		attempt := func() error {
			payload, approval, raw := localGenerationInput(t, r.doc, []GenerationLogEvidence{item}, r.f.now)
			prepared, e := r.store.PrepareLocalGeneration(ctx, payload, approval, raw, time.Now())
			require.Nil(t, prepared)
			return e
		}
		// No landmark or resolution requests this evidence. Reject unsolicited
		// records without authenticating them or changing the frozen state.
		require.ErrorIs(t, attempt(), ErrState)
		r.reopen(t, false)
		same, e := r.store.PendingConflict(ctx, 1)
		require.NoError(t, e)
		require.Equal(t, old, same)
		// A resolution explicitly names an R even without landmarks.
		choice := old
		choice.Resume = GenerationHead{Log: 1, Size: 5, Root: root}
		r.doc.Resolution = &choice
		r.rejectUnauthenticatedPreparation(t, root)
		// An expired but otherwise qualified third opinion invalidates the approval.
		before := r.capture(t)
		f := r.f
		f.now = f.now.Add(-5 * time.Minute)
		item = f.signedSize(t, 1, 5, root)
		item.Subtrees = nil
		r.doc.Continuity.MaxAgeSeconds = 600
		e = attempt()
		require.ErrorIs(t, e, ErrDivergence)
		r.reopen(t, false)
		require.Len(t, r.pending(t).Additional, 1)
		// A contradiction valid under the installed policy must survive
		// even if the proposed recovery window would reject the opinion.
		root = merkle.LeafHash([]byte("another contradictory reference"))
		choice.Resume.Root = root
		f = r.f
		f.now = f.now.Add(-time.Minute)
		item = f.signedSize(t, 1, 5, root)
		item.Subtrees = nil
		r.doc.Continuity.MaxAgeSeconds = 15
		require.ErrorIs(t, attempt(), ErrDivergence)
		r.reopen(t, false)
		prev, e := before.current()
		require.NoError(t, e)
		next, e := r.capture(t).current()
		require.NoError(t, e)
		require.Equal(t, prev.policy, next.policy)
		require.Equal(t, prev.security.Version, next.security.Version)
		after, e := r.store.PendingConflict(ctx, 1)
		require.NoError(t, e)
		require.Equal(t, old.Resume, after.Resume)
		require.Equal(t, old.Conflict, after.Conflict)
		require.Len(t, after.Additional, 2)
		require.NotEqual(t, after.Additional[0].SecondID, after.Additional[1].SecondID)
		require.Equal(t, root, after.Additional[1].Second)
	})

	t.Run("files-policy-after-restart", func(t *testing.T) {
		ctx := t.Context()
		r := newCrossReader(t, 8)
		_, _ = r.conflictProof(t)
		r.reopen(t, false)
		old, e := r.store.PendingConflict(ctx, 1)
		require.NoError(t, e)
		v, e := r.store.OpenVerifier(ctx, 1, r.crl, time.Now())
		require.Nil(t, v)
		require.ErrorIs(t, e, ErrDivergence)
		r.doc.Distribution = sourceFiles
		r.doc.Continuity.Sources = []string{sourceFiles}
		r.doc.LDP = nil
		r.doc.Public = nil
		r.doc.PolicyVersion++
		r.doc.Logs = r.f.document.Logs[:1]
		root := merkle.LeafHash([]byte("policy update third root"))
		r.rejectUnauthenticatedPreparation(t, root)
		// An expired but otherwise qualified third opinion invalidates the approval.
		before := r.capture(t)
		r.doc.Continuity.MaxAgeSeconds = 600
		f := r.f
		f.now = f.now.Add(-5 * time.Minute)
		older := f.signedSize(t, 1, 5, root)
		older.Subtrees = nil
		payload, approval, raw := localGenerationInput(t, r.doc, []GenerationLogEvidence{older}, r.f.now)
		prepared, e := r.store.PrepareLocalGeneration(ctx, payload, approval, raw, time.Now())
		require.Nil(t, prepared)
		require.ErrorIs(t, e, ErrDivergence)
		r.reopen(t, false)
		require.Len(t, r.pending(t).Additional, 1)
		// Only the installed policy accepts this one-minute-old opinion.
		// Preserve it without advancing H or activating the proposal.
		r.doc.Continuity.MaxAgeSeconds = 15
		f = r.f
		f.now = f.now.Add(-time.Minute)
		item := f.signedSize(t, 1, 5, root)
		// The later package cannot replace the policy or hide the new
		// authenticated root behind missing subtree material.
		item.Subtrees = nil
		payload, approval, raw = localGenerationInput(t, r.doc, []GenerationLogEvidence{item}, r.f.now)
		prepared, e = r.store.PrepareLocalGeneration(ctx, payload, approval, raw, time.Now())
		require.Nil(t, prepared)
		require.ErrorIs(t, e, ErrDivergence)
		r.reopen(t, false)
		current, e := r.store.PendingConflict(ctx, 1)
		require.NoError(t, e)
		require.Equal(t, old.Resume, current.Resume)
		require.Equal(t, old.Conflict, current.Conflict)
		require.Len(t, current.Additional, 2)
		require.NotEqual(t, current.Additional[0].SecondID, current.Additional[1].SecondID)
		require.Equal(t, root, current.Additional[0].Second)
		prev, e := before.current()
		require.NoError(t, e)
		next, e := r.capture(t).current()
		require.NoError(t, e)
		require.Equal(t, prev.policy, next.policy)
		require.Equal(t, prev.security.Version, next.security.Version)
	})

	for _, source := range []string{sourceFiles, sourcePrivate, sourcePublic, sourceLDP} {
		t.Run("frozen-"+source, func(t *testing.T) {
			ctx := t.Context()
			r := newCrossReader(t, 8)
			v, _ := r.conflictProof(t)
			initial, e := r.store.PendingConflict(ctx, 1)
			require.NoError(t, e)
			third := merkle.LeafHash([]byte("third after freeze"))
			packet := r.packet(t, v, source, 0, 5, 0)
			packet.Log = r.f.signedSize(t, 1, 5, third)
			if source == sourceLDP {
				c := signedLDPCheckpoint(t, r.f, 5, third)
				packet.Log.LDP = &c
				packet.Log.Cosigners = nil
			}
			if source == sourceFiles {
				packet.Log.Subtrees = nil
				raw := crossBytes(t, packet)
				require.ErrorIs(t, v.PreviewCheckpoint(ctx, raw), ErrDivergence)
				unchanged, e := r.store.PendingConflict(ctx, 1)
				require.NoError(t, e)
				require.Equal(t, initial, unchanged)
				require.ErrorIs(t, v.SubmitCheckpoint(ctx, raw), ErrDivergence)
			} else {
				live, e := v.AcquireSubtree(ctx, crossBytes(t, packet), time.Hour, 0, time.Now())
				require.ErrorIs(t, e, ErrDivergence)
				require.Nil(t, live)
			}
			r.reopen(t, false)
			stored, e := r.store.PendingConflict(ctx, 1)
			require.NoError(t, e)
			require.Equal(t, initial.Resume, stored.Resume)
			require.Equal(t, initial.Conflict, stored.Conflict)
			require.Len(t, stored.Additional, 1)
			require.Equal(t, third, stored.Additional[0].Second)
		})
	}
	ctx := t.Context()
	r := newCrossReader(t, 8)
	r.advance(t, sourceFiles, 0, 3)
	v := r.verifier(t)
	first := r.packet(t, v, sourceLDP, 0, 5, 0).Log.LDP
	second := signedLDPCheckpoint(t, r.f, 5, merkle.LeafHash([]byte("second")))
	third := signedLDPCheckpoint(t, r.f, 5, merkle.LeafHash([]byte("third")))
	require.ErrorIs(t, v.CheckLDPTargets(ctx, second, first), ErrDivergence)
	stale, err := r.store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	require.ErrorIs(t, v.CheckLDPTargets(ctx, third, nil), ErrDivergence)
	require.ErrorIs(t, v.CheckLDPTargets(ctx, third, nil), ErrDivergence)
	nextA := r.packet(t, v, sourcePublic, 0, 7, 0).Log
	nextB := r.f.signedSize(t, 1, 7, merkle.LeafHash([]byte("other size")))
	require.ErrorIs(t, v.CheckDistributionTargets(ctx, sourcePublic, nextB, &nextA, time.Hour, 0), ErrDivergence)
	r.reopen(t, false)
	stored, err := r.store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	require.Equal(t, stale.Conflict, stored.Conflict)
	require.Equal(t, stale.Resume, stored.Resume)
	require.Len(t, stored.Additional, 2)
	checkEqualAlarm(t, stored.Additional[0], 5, first.Root, third.Root)
	checkEqualAlarm(t, stored.Additional[1], 7, nextA.Root, nextB.Root)
	r.doc.PolicyVersion++
	r.doc.Continuity.Sources = []string{sourceFiles}
	r.doc.Public = nil
	r.doc.LDP = nil
	r.doc.Distribution = sourceFiles
	r.doc.Resolution = &stale
	payload, ap, proof := localGenerationInput(t, r.doc, nil, r.f.now)
	_, err = r.store.PrepareLocalGeneration(ctx, payload, ap, proof, r.f.now)
	require.ErrorIs(t, err, ErrState)
	r.doc.Resolution = nil
	r.install(t)
	still, err := r.store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	require.Equal(t, stored, still)
	_, err = r.store.OpenVerifier(ctx, 1, r.crl, time.Now())
	require.ErrorIs(t, err, ErrDivergence)
	_, err = r.store.OpenVerifier(ctx, 2, r.crl, time.Now())
	require.NoError(t, err)
}

// Traverse both local approval paths with an already frozen, reopened log.
// The untrusted opinion is at the conflicting size and would extend the alarm.
func (r *crossReader) rejectUnauthenticatedPreparation(t *testing.T, root merkle.Hash) {
	t.Helper()
	ctx := t.Context()
	before := r.capture(t)
	old, err := r.store.PendingConflict(ctx, 1)
	require.NoError(t, err)
	for _, reason := range []string{"signature", "future", "quorum"} {
		t.Run(reason, func(t *testing.T) {
			f := r.f
			switch reason {
			case "future":
				f.now = f.now.Add(time.Hour)
			}
			e := f.signedSize(t, 1, 5, root)
			e.Subtrees = nil
			switch reason {
			case "signature":
				e.Cosigners[0].Note[0] ^= 1
			case "quorum":
				e.Cosigners = e.Cosigners[:1]
			}
			payload, approval, raw := localGenerationInput(t, r.doc, []GenerationLogEvidence{e}, r.f.now)
			prepared, err := r.store.PrepareLocalGeneration(ctx, payload, approval, raw, time.Now())
			require.Nil(t, prepared)
			require.Error(t, err)
			require.NotErrorIs(t, err, ErrDivergence)
			require.Equal(t, before, r.capture(t))
			after, err := r.store.PendingConflict(ctx, 1)
			require.NoError(t, err)
			require.Equal(t, old, after)
		})
	}
	r.reopen(t, false)
	require.Equal(t, before, r.capture(t))
}

// A normal files profile without continuity cannot be treated as v3.
func TestContinuityOptIn(t *testing.T) {
	r := newCrossReader(t, 8)
	d := cloneGenerationDocument(t, r.doc)
	d.Continuity = nil
	d.Distribution = sourceFiles
	d.LDP = nil
	d.Public = nil
	require.NoError(t, d.validate(r.f.now))
	require.False(t, d.AllowsSource(sourceLDP))
	d.Distribution = sourceLDP
	d.LDP = r.doc.LDP
	require.ErrorIs(t, d.validateSources(), ErrState)
	require.ErrorIs(t, d.validate(r.f.now), ErrState)
	d.Continuity = &ContinuityPolicy{Sources: []string{sourceLDP}, MaxAgeSeconds: 120, AllowBootstrap: true}
	require.NoError(t, d.validate(r.f.now))
}
