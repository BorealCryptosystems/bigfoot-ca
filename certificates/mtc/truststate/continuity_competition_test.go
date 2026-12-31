// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"bytes"
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Interleave real publications just before the native compare; no synthetic
// transaction response or replacement clock participates in these tests.
func exerciseContinuityCompetition(t *testing.T, fresh crossFactory) {
	exerciseConflictDecision(t, fresh)
	t.Run("alarm-invalid-subtree", func(t *testing.T) {
		r := fresh(t, 9)
		r.advance(t, sourceFiles, 0, 4)
		v := r.verifier(t)
		p := r.packet(t, v, sourceLDP, 0, 4, 0)
		p.Landmark.ExpiresAt = 0
		p.Log.Subtrees = nil
		ctx := t.Context()
		require.ErrorIs(t, r.submit(t, v, p), ErrState)
		require.NoError(t, v.Current(ctx, time.Now()))
		fork := signedLDPCheckpoint(t, r.f, 4, merkle.LeafHash([]byte("signed fork")))
		p.Log.LDP = &fork
		p.Log.Root = fork.Root
		require.ErrorIs(t, r.submit(t, v, p), ErrDivergence)
		alarm, err := r.store.PendingConflict(ctx, 1)
		require.NoError(t, err)
		require.Equal(t, alarm.Resume.Root, alarm.Conflict.First)
		require.Equal(t, fork.Root, alarm.Conflict.Second)
		third := signedLDPCheckpoint(t, r.f, 4, merkle.LeafHash([]byte("third")))
		require.ErrorIs(t, v.CheckLDPTargets(ctx, third, nil), ErrDivergence)
		updated, err := r.store.PendingConflict(ctx, 1)
		require.NoError(t, err)
		require.Equal(t, alarm.Resume, updated.Resume)
		require.Len(t, updated.Additional, 1)
		require.Equal(t, third.Root, updated.Additional[0].Second)
	})

	for _, action := range []string{"older", "crl", "policy", "alarm", "file-alarm", "older-alarm", "alarm-cancel", "alarm-policy", "alarm-later", "alarm-acquire", "alarm-bounded", "bounded"} {
		t.Run(action, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := fresh(t, 9)
			r.advance(t, sourceFiles, 0, 4)
			v := r.verifier(t)
			db := &observedGenerationDatabase{generationDatabase: v.store.pair.anchor.db}
			v.store.pair.anchor.db = db
			count := 0
			if action == "alarm-cancel" || action == "alarm-policy" {
				// Only the anchor is read to classify the first write conflict.
				// Change the configuration on the next admission attempt.
				armed := true
				v.store.pair.configuration.db = &captureInterleavingDB{
					generationDatabase: v.store.pair.configuration.db,
					beforeFirstPage: func() {
						if count == 0 || !armed {
							return
						}
						armed = false
						if action == "alarm-cancel" {
							cancel()
						} else {
							r.doc.PolicyVersion++
							r.install(t)
						}
					},
				}
			}
			db.beforeUpdate = func() {
				count++
				if action == "alarm-bounded" && count == 4 {
					// The normal budget was spent. The fourth call can only record denial.
					db.beforeUpdate = nil
					return
				}
				require.LessOrEqual(t, count, 3)
				if action != "bounded" && action != "alarm-bounded" {
					db.beforeUpdate = nil
				}
				switch action {
				case "crl":
					r.crl = r.f.crl(t, 8, false)
					_, err := r.store.RefreshGenerationCRL(ctx, v.security.Version, v.security.Digest, r.crl, time.Now())
					require.NoError(t, err)
				case "policy":
					r.doc.PolicyVersion++
					r.install(t)
				case "older-alarm", "alarm-later", "alarm-acquire":
					r.advance(t, sourceFiles, 5, 6)
				default:
					r.advance(t, sourceFiles, uint64(count+3), uint64(count+4))
				}
			}
			switch action {
			case "older":
				old := r.packet(t, v, sourceLDP, 4, 2, 0)
				leaf, err := v.VerifyOlderRelative(ctx, crossBytes(t, old), r.f.relative)
				require.ErrorIs(t, err, ErrHeadConflict)
				require.Nil(t, leaf)
				r.checkHead(t, 5)
			case "alarm-later", "alarm-acquire":
				// The peer publishes size 5 after this verifier captured size 4,
				// then advances to size 6 before the alarm can be stored.
				r.advance(t, sourceFiles, 4, 5)
				fork := signedLDPCheckpoint(t, r.f, 5, merkle.LeafHash([]byte("intermediate fork")))
				var err error
				if action == "alarm-later" {
					err = v.CheckLDPTargets(ctx, fork, nil)
				} else {
					other := r.packet(t, v, sourceLDP, 0, 5, 0)
					other.Log.Root = fork.Root
					other.Log.LDP = &fork
					var live *GenerationLiveSubtree
					live, err = v.AcquireSubtree(ctx, crossBytes(t, other), time.Hour, 0, time.Now())
					require.Nil(t, live)
				}
				require.ErrorIs(t, err, ErrDivergence)
				require.NotErrorIs(t, err, errAlarmPending)
				require.NotErrorIs(t, err, ErrHeadAdvanced)
				checkRecordedFork(t, r, 5, 6, fork.Root)
				require.ErrorIs(t, v.CheckLDPTargets(ctx, fork, nil), ErrDivergence)
			case "older-alarm":
				// The captured target becomes historical before validation.
				r.advance(t, sourceFiles, 4, 5)
				fork := r.packet(t, v, sourceLDP, 0, 4, 0)
				fork.Log.Root = merkle.LeafHash([]byte("historical fork"))
				c := signedLDPCheckpoint(t, r.f, 4, fork.Log.Root)
				fork.Log.LDP = &c
				leaf, err := v.VerifyOlderRelative(ctx, crossBytes(t, fork), r.f.relative)
				require.Nil(t, leaf)
				require.ErrorIs(t, err, ErrDivergence)
				require.NotErrorIs(t, err, errAlarmPending)
				checkRecordedFork(t, r, 4, 6, fork.Log.Root)
			case "alarm-bounded", "alarm-cancel", "alarm-policy":
				fork := r.f.signedSize(t, 1, 4, merkle.LeafHash([]byte("persistent alarm")))
				err := v.SubmitCheckpoint(ctx, checkpointPacket(t, v, fork))
				require.ErrorIs(t, err, ErrDivergence)
				require.ErrorIs(t, err, ErrHeadConflict)
				require.NotErrorIs(t, err, errAlarmPending)
				expected := uint64(5)
				if action == "alarm-bounded" {
					require.Equal(t, 4, count)
					expected = 7
				} else if action == "alarm-cancel" {
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.ErrorIs(t, err, ErrGenerationChanged)
				}
				checkRecordedFork(t, r, 4, expected, fork.Root)
				_, openErr := r.store.OpenVerifier(t.Context(), 1, r.crl, time.Now())
				require.ErrorIs(t, openErr, ErrDivergence)
				return
			case "file-alarm":
				fork := r.f.signedSize(t, 1, 4, merkle.LeafHash([]byte("file fork")))
				require.ErrorIs(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, fork)), ErrDivergence)
				conflict, err := r.store.PendingConflict(ctx, 1)
				require.NoError(t, err)
				require.Equal(t, uint64(5), conflict.Resume.Size)
				require.Equal(t, uint64(4), conflict.Conflict.Size)
			case "alarm":
				a := signedLDPCheckpoint(t, r.f, 4, merkle.LeafHash([]byte("independent opinion")))
				require.ErrorIs(t, v.CheckLDPTargets(ctx, a, nil), ErrDivergence)
				conflict, err := r.store.PendingConflict(ctx, 1)
				require.NoError(t, err)
				require.Equal(t, uint64(5), conflict.Resume.Size)
				require.Equal(t, uint64(4), conflict.Conflict.Size)
			case "bounded":
				// Each previous target is ahead of H and covers all intermediate cuts.
				p := r.packet(t, v, sourceLDP, 4, 9, 0)
				all, err := merkle.BuildPartition([]uint64{0, 4, 5, 6, 7, 8, 9}, r.entries.SubtreeHash)
				require.NoError(t, err)
				p.Log.Partition = &all
				require.ErrorIs(t, r.submit(t, v, p), ErrHeadConflict)
				require.Equal(t, 3, count)
				r.checkHead(t, 7)
				return
			default:
				update := r.packet(t, v, sourceFiles, 4, 6, 0)
				want := ErrGenerationChanged
				if action == "crl" {
					want = ErrGenerationCRLChanged
				}
				require.ErrorIs(t, r.submit(t, v, update), want)
				r.checkHead(t, 4)
			}
			require.Equal(t, 1, count)
		})
	}
}

// A later compatible advance does not invalidate a committed head. Failure
// to observe a committed head never authorizes replay or application use.
func exerciseGenerationPostCommitObservation(t *testing.T, fresh crossFactory) {
	for _, source := range []string{sourceFiles, sourceLDP} {
		for _, stage := range []string{"readback", "clock", "cancel-readback", "cancel-clock", "current", "readback-crl", "readback-policy", "readback-alarm", "clock-crl", "clock-policy", "clock-alarm", "unchanged", "successor-clock"} {
			if source == sourceFiles && stage == "current" {
				continue
			}
			t.Run(source+"-"+stage, func(t *testing.T) {
				r := fresh(t, 4)
				r.advance(t, sourceFiles, 0, 1)
				v := r.verifier(t)
				shadow := *v.store
				v.store = &shadow
				config := &observedGenerationDatabase{generationDatabase: shadow.pair.configuration.db}
				anchor := &observedGenerationDatabase{generationDatabase: shadow.pair.anchor.db}
				shadow.pair.configuration.db = config
				shadow.pair.anchor.db = anchor
				calls := 0
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var want error = context.Canceled
				var clocks, disruptions int
				if stage == "unchanged" {
					// Interleave three real NoSQL row changes between bounded
					// point and page reads. Restore the exact committed value
					// on the last change. No reader ever accepts a torn row.
					var committed []byte
					key := generationKeys[generationPolicyField]
					shadow.pair.configuration.db = &captureInterleavingDB{
						generationDatabase: config,
						beforeFirstPage: func() {
							if calls == 0 || disruptions == 3 {
								return
							}
							if disruptions == 0 {
								value, err := config.Get(generationTable, key)
								require.NoError(t, err)
								committed = bytes.Clone(value)
							}
							disruptions++
							value := bytes.Clone(committed)
							if disruptions != 3 {
								value[len(value)-1] ^= byte(disruptions)
							}
							require.NoError(t, config.Set(generationTable, key, value))
						},
					}
				}
				change := func() {
					switch stage {
					case "readback-crl", "clock-crl":
						want = ErrGenerationCRLChanged
						r.crl = r.f.crl(t, 8, false)
						_, err := r.store.RefreshGenerationCRL(t.Context(), v.security.Version, v.security.Digest, r.crl, time.Now())
						require.NoError(t, err)
					case "readback-policy", "clock-policy":
						want = ErrGenerationChanged
						r.doc.PolicyVersion++
						r.install(t)
					case "readback-alarm", "clock-alarm":
						want = ErrDivergence
						other := r.verifier(t)
						fork := r.f.signedSize(t, 1, 2, merkle.LeafHash([]byte("post-commit fork")))
						require.ErrorIs(t, other.SubmitCheckpoint(t.Context(), checkpointPacket(t, other, fork)), ErrDivergence)
					}
				}
				config.afterUpdate = func() {
					calls++
					require.Equal(t, 1, calls)
					switch stage {
					case "readback-crl", "readback-policy", "readback-alarm":
						change()
					case "clock-crl", "clock-policy", "clock-alarm":
						anchor.beforeUpdate = func() { anchor.beforeUpdate = nil; change() }
					case "successor-clock":
						r.advance(t, sourceFiles, 2, 3)
						anchor.beforeUpdate = func() { clocks++; cancel() }
					case "unchanged":
						anchor.beforeUpdate = func() { clocks++ }
					case "readback":
						r.advance(t, sourceFiles, 2, 3)
					case "clock":
						anchor.beforeUpdate = func() { anchor.beforeUpdate = nil; r.advance(t, sourceFiles, 2, 3) }
					case "cancel-readback":
						cancel()
					case "cancel-clock":
						anchor.beforeUpdate = cancel
					case "current":
						anchor.afterUpdate = cancel
					}
				}
				packet := crossBytes(t, r.packet(t, v, source, 1, 2, 0))
				success := stage == "readback" || stage == "clock" || stage == "unchanged"
				var err error
				if source == sourceFiles {
					var status CheckpointSubmission
					status, err = v.SubmitCheckpointWithResult(ctx, packet)
					require.Equal(t, HeadAdvanced, status)
				} else {
					var live *GenerationLiveSubtree
					live, err = v.AcquireSubtree(ctx, packet, time.Hour, 0, time.Now())
					if success {
						require.NotNil(t, live)
					} else {
						require.Nil(t, live)
					}
				}
				require.Equal(t, 1, calls)
				if success {
					require.NoError(t, err)
					if stage == "unchanged" {
						require.Equal(t, 3, disruptions)
						require.Equal(t, 1, clocks)
						_, alarm := r.store.PendingConflict(ctx, 1)
						require.ErrorIs(t, alarm, ErrState)
						same := r.verifier(t)
						window := generationTimeWindow{start: time.Now().Add(-time.Hour), end: time.Now().Add(time.Hour)}
						require.NoError(t, v.acceptSuccessor(ctx, same.security, window))
						require.Equal(t, 2, clocks)
						window.end = time.Now().Add(-time.Minute)
						require.ErrorIs(t, v.acceptSuccessor(ctx, same.security, window), ErrValidationExpired)
						r.checkHead(t, 2)
						return
					}
					r.checkHead(t, 3)
					return
				}
				require.ErrorIs(t, err, ErrGenerationObservationFailed)
				require.ErrorIs(t, err, ErrHeadAdvanced)
				require.ErrorIs(t, err, want)
				require.False(t, retryAdmission(err))
				switch {
				case want == ErrDivergence:
					c, err := r.store.PendingConflict(t.Context(), 1)
					require.NoError(t, err)
					require.Equal(t, uint64(2), c.Resume.Size)
				case stage == "successor-clock":
					require.Equal(t, 1, clocks)
					r.checkHead(t, 3)
				default:
					r.checkHead(t, 2)
				}
			})
		}
	}
}

func checkRecordedFork(t *testing.T, r *crossReader, disputed, resume uint64, other merkle.Hash) {
	t.Helper()
	first, err := r.entries.SubtreeHash(0, disputed)
	require.NoError(t, err)
	head, err := r.entries.SubtreeHash(0, resume)
	require.NoError(t, err)
	conflict, err := r.store.PendingConflict(t.Context(), 1)
	require.NoError(t, err)
	require.Equal(t, HeadConflict{Size: disputed, First: first, Second: other}, conflict.Conflict)
	require.Equal(t, GenerationHead{Log: 1, Size: resume, Root: head}, conflict.Resume)
	pair := r.store.pair
	use, err := OpenGenerationForUse(t.Context(), pair.configuration.db, pair.anchor.db, r.doc.Instance, 1<<20)
	require.NoError(t, err)
	v, err := use.OpenVerifier(t.Context(), 1, r.crl, time.Now())
	require.ErrorIs(t, err, ErrDivergence)
	require.Nil(t, v)
}

func exerciseGenerationApplicationOutcome(t *testing.T, fresh crossFactory) {
	for _, src := range []struct{ name, source string }{{"private", sourcePrivate}, {sourceLDP, sourceLDP}} {
		t.Run(src.name, func(t *testing.T) {
			for _, action := range []string{"advanced", "confirmed"} {
				t.Run(action, func(t *testing.T) {
					r := fresh(t, 4)
					r.advance(t, sourceFiles, 0, 1)
					v := r.verifier(t)
					data := crossBytes(t, r.packet(t, v, src.source, 1, 2, 0))
					if action == "confirmed" {
						r.advance(t, sourceFiles, 1, 2)
					}
					live, err := v.AcquireSubtree(t.Context(), data, time.Hour, 0, time.Now())
					require.NoError(t, err)
					check := func(err, cause error) {
						require.ErrorIs(t, err, cause)
						if action == "advanced" {
							require.ErrorIs(t, err, ErrHeadAdvanced)
						} else {
							require.NotErrorIs(t, err, ErrHeadAdvanced)
						}
					}
					now := live.expires
					check(live.Current(t.Context(), now), ErrValidationExpired)
					_, _, err = live.Landmark(t.Context(), now)
					if src.source == sourceLDP {
						check(err, ErrUnattestedLandmark)
					} else {
						check(err, ErrValidationExpired)
					}
					canceled, cancel := context.WithCancel(t.Context())
					cancel()
					check(live.Current(canceled, time.Now()), context.Canceled)
					_, _, err = live.Landmark(canceled, time.Now())
					if src.source == sourceLDP {
						check(err, ErrUnattestedLandmark)
					} else {
						check(err, context.Canceled)
					}
					for _, verify := range []func(context.Context, []byte, time.Time) (*x509.Certificate, error){live.VerifyStandalone, live.VerifyRelative, live.VerifyRelativeForLifecycle} {
						leaf, err := verify(t.Context(), r.f.relative, now)
						require.Nil(t, leaf)
						check(err, ErrValidationExpired)
					}
					r.checkHead(t, 2)
				})
			}
		})
	}
}
