// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27 && !nomysql && !nopgx && !windows

package truststate

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
	"os"
	"os/exec"
	"testing"
	"time"
)

type childCheckpoint struct {
	Step           *journalStep
	Pin            TrustInstancePin
	Engine, Prefix string
	Packet         []byte
	LDP            bool
	Want           string
	Pending        CheckpointResolution
	CRL            []byte
}

func runCheckpointChild(t *testing.T) {
	testutil.ConfigureSQLTLS(t)
	var p childCheckpoint
	input := json.NewDecoder(os.Stdin)
	require.NoError(t, input.Decode(&p))
	var db [2]database.DB
	for i, role := range []string{"STATE", "ANCHOR"} {
		dsn := os.Getenv(p.Prefix + role + "_ADMIN")
		handle, err := nosql.New(p.Engine, dsn, database.WithSQLOperationTimeout(60*time.Second))
		if err != nil {
			t.Fatal("isolated service unavailable")
		}
		defer handle.Close()
		db[i] = handle
	}
	if p.Step != nil {
		store, err := OpenGenerationForUpdate(t.Context(), db[0], db[1], p.Pin, 1<<20)
		require.NoError(t, err)
		p.Step.apply(t, store)
		return
	}
	store, err := OpenGenerationForUse(t.Context(), db[0], db[1], p.Pin, 1<<20)
	require.NoError(t, err)
	if p.Want == "frozen" {
		// A fresh process receives only public inputs. Neither the earlier
		// verifier nor either of the parent's storage handles is available.
		_, current, _, err := store.currentDocument(t.Context(), time.Now())
		require.NoError(t, err)
		head := current.security.logState(1)
		require.Equal(t, p.Pending.Resume, current.security.head(1))
		require.True(t, p.Pending.matches(head))
		require.Equal(t, uint64(4), head.PMax.Size)
		_, err = store.OpenVerifier(t.Context(), 1, p.CRL, time.Now())
		require.ErrorIs(t, err, ErrDivergence)
		return
	}
	v, err := store.OpenVerifier(t.Context(), 1, nil, time.Now())
	require.NoError(t, err)
	_, h := v.CapturedHead()
	require.Equal(t, uint64(1), h.Size)
	signal := os.NewFile(3, "ready")
	defer signal.Close()
	barrier := func() {
		_, err := signal.Write([]byte{1})
		require.NoError(t, err)
		var proceed bool
		require.NoError(t, input.Decode(&proceed))
		require.True(t, proceed)
	}
	var outcome CheckpointSubmission
	writes := 0
	compares := 0
	if p.Want == "concurrent" {
		// Both compares use the original anchor before either writer proceeds.
		a := &observedGenerationDatabase{generationDatabase: store.pair.anchor.db}
		a.beforeUpdate = func() {
			compares++
			if compares == 1 {
				barrier()
			}
		}
		store.pair.anchor.db = a
		store.pair.configuration.db = &observedGenerationDatabase{generationDatabase: store.pair.configuration.db, afterUpdate: func() { writes++ }}
	} else {
		barrier()
	}
	if p.LDP {
		var live *GenerationLiveSubtree
		live, err = v.AcquireSubtreeAtHead(t.Context(), p.Packet, h, time.Minute, 0, time.Now())
		if live != nil && live.advanced {
			outcome = HeadAdvanced
		} else {
			outcome = HeadConfirmedSameSize
		}
	} else {
		outcome, err = v.SubmitCheckpointWithResult(t.Context(), p.Packet)
	}
	switch p.Want {
	case "proof":
		require.ErrorIs(t, err, ErrContinuityProof)
	case "older":
		require.ErrorIs(t, err, ErrOlderCheckpoint)
	case "concurrent":
		require.NoError(t, err)
		require.LessOrEqual(t, writes, 1)
		require.Equal(t, 2, compares, "winner publishes then accepts, loser compares then confirms")
		require.Equal(t, writes == 1, outcome == HeadAdvanced)
		_, err = signal.Write([]byte{byte(outcome)})
		require.NoError(t, err)
	default:
		require.NoError(t, err)
	}
}

func TestGenerationSharedCheckpointProcesses(t *testing.T) {
	if os.Getenv("BIGFOOT_CHECKPOINT_CHILD") == "1" {
		runCheckpointChild(t)
		return
	}
	testutil.ConfigureSQLTLS(t)
	for _, engine := range []struct{ name, prefix string }{{"postgresql", "BIGFOOT_GENERATION_PG_"}, {"mysql", "BIGFOOT_GENERATION_MY_"}} {
		t.Run(engine.name, func(t *testing.T) {
			pair := openSharedGenerationDiagnosticPair(t, engine.name, engine.prefix)
			for order := range 5 + len(journalOrders) {
				if order != 0 {
					for _, d := range []generationDomain{pair.configuration, pair.anchor} {
						require.NoError(t, d.db.DeleteTable(generationTable))
						require.NoError(t, d.db.CreateTable(generationTable))
						require.NoError(t, d.db.(database.ValueCapacity).EnsureValueCapacity(generationTable, (1<<20)+40, true))
					}
				}
				if order >= 5 {
					name := journalOrders[order-5]
					t.Run(name, func(t *testing.T) {
						r := newBackendCrossReader(t, 8, pair)
						exerciseJournalOrder(t, r, name, func(step journalStep) {
							ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
							defer cancel()
							in, err := json.Marshal(childCheckpoint{Pin: r.doc.Instance, Engine: engine.name, Prefix: engine.prefix, Step: &step})
							require.NoError(t, err)
							child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGenerationSharedCheckpointProcesses$")
							child.Env = append(os.Environ(), "BIGFOOT_CHECKPOINT_CHILD=1")
							child.Stdin = bytes.NewReader(in)
							require.NoError(t, child.Run(), step.Action)
						})
					})
					continue
				}
				if order == 4 {
					t.Run("pmax-restart", func(t *testing.T) {
						r := newBackendCrossReader(t, 8, pair)
						r.permitConflict(t, true)
						leaf := r.fourthLeaf(t)
						_, proof := r.conflictProof(t)
						r.coverFourth(t, &proof)
						r.decide(t, proof, leaf, proof.Prefix)
						expected := r.pending(t)
						require.Equal(t, proof.Prefix, expected.PMax)
						in, err := json.Marshal(childCheckpoint{Pin: r.doc.Instance, Engine: engine.name, Prefix: engine.prefix, Want: "frozen", Pending: expected, CRL: r.crl})
						require.NoError(t, err)
						ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
						defer cancel()
						child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGenerationSharedCheckpointProcesses$")
						child.Env = append(os.Environ(), "BIGFOOT_CHECKPOINT_CHILD=1")
						child.Stdin = bytes.NewReader(in)
						require.NoError(t, child.Run())
						require.Equal(t, expected, r.pending(t))
					})
					continue
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
				f.document.Continuity = &ContinuityPolicy{Sources: []string{"files", "ldp-amendment-v3"}, MaxAgeSeconds: 90, AllowBootstrap: true}
				f.document.LDP = checkpointRetrievalPolicy()
				store, err := OpenGenerationForUpdate(ctx, pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
				require.NoError(t, err)
				installUsageGeneration(t, store, f.document, []GenerationLogEvidence{f.evidence}, f.now)
				v, err := store.OpenVerifier(ctx, 1, nil, f.now)
				require.NoError(t, err)
				b, c := merkle.LeafHash([]byte("b")), merkle.LeafHash([]byte("c"))
				ab := merkle.NodeHash(f.evidence.Root, b)
				n1 := f.signedSize(t, 1, 2, ab)
				n1.PreviousConsistency = []merkle.Hash{b}
				if order == 2 {
					b = merkle.LeafHash([]byte("different"))
					ab = merkle.NodeHash(f.evidence.Root, b)
				}
				n2 := f.signedSize(t, 1, 3, merkle.NodeHash(ab, c))
				n2.PreviousConsistency = []merkle.Hash{b, c}
				if order == 1 {
					n1, n2 = n2, n1
				}
				if order == 3 {
					n2 = n1
				}
				var releases, joins []func()
				var outcomes []byte
				for i, target := range []GenerationLogEvidence{n1, n2} {
					ready, signal, err := os.Pipe()
					require.NoError(t, err)
					defer ready.Close()
					child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGenerationSharedCheckpointProcesses$")
					child.Env = append(os.Environ(), "BIGFOOT_CHECKPOINT_CHILD=1")
					child.ExtraFiles = []*os.File{signal}
					stdin, err := child.StdinPipe()
					require.NoError(t, err)
					require.NoError(t, child.Start())
					require.NoError(t, signal.Close())
					enc := json.NewEncoder(stdin)
					want := ""
					if i == 1 {
						want = "proof"
						if order == 1 {
							want = "older"
						}
					}
					if order == 3 {
						want = "concurrent"
					}
					packet := checkpointPacket(t, v, target)
					viaLDP := target.Size == 2 && (order != 3 || i == 0)
					if viaLDP {
						checkpoint := signedLDPCheckpoint(t, f, target.Size, target.Root)
						target.LDP = &checkpoint
						target.Cosigners = nil
						target.Partition = &merkle.Partition{Version: 1, Cuts: []uint64{0, 1, 2}, Hashes: []merkle.Hash{f.evidence.Root, target.PreviousConsistency[0]}}
						target.Subtrees[0].Consistency = target.PreviousConsistency
						target.PreviousConsistency = nil
						packet = crossBytes(t, GenerationLiveEvidenceV1{FormatVersion: 1, Instance: v.security.Identity, PolicyVersion: v.security.Version, Digest: v.security.Digest, Source: "ldp-amendment-v3", Log: target, Landmark: f.document.Logs[0].Retained[0]})
					}
					require.NoError(t, enc.Encode(childCheckpoint{Pin: f.document.Instance, Engine: engine.name, Prefix: engine.prefix, Packet: packet, LDP: viaLDP, Want: want}))
					var ack [1]byte
					_, err = ready.Read(ack[:])
					require.NoError(t, err)
					require.Equal(t, byte(1), ack[0])
					releases = append(releases, func() {
						require.NoError(t, enc.Encode(true))
						require.NoError(t, stdin.Close())
					})
					joins = append(joins, func() {
						require.NoError(t, child.Wait())
						if order == 3 {
							_, err := ready.Read(ack[:])
							require.NoError(t, err)
							outcomes = append(outcomes, ack[0])
						}
					})
				}
				for i, release := range releases {
					release()
					if order != 3 {
						joins[i]()
					}
				}
				if order == 3 {
					for _, join := range joins {
						join()
					}
					require.ElementsMatch(t, []byte{byte(HeadAdvanced), byte(HeadConfirmedSameSize)}, outcomes)
					t.Logf("concurrent outcomes %v", outcomes)
				}
				h, err := store.ExportGenerationHeads(ctx)
				require.NoError(t, err)
				require.Len(t, h.Heads, 1)
				require.Equal(t, n1.Root, h.Heads[0].Root)
				if order == 3 {
					// A lost readback after both native commits is not an
					// invitation to submit the same command a second time.
					fresh, err := store.OpenVerifier(ctx, 1, nil, time.Now())
					require.NoError(t, err)
					target := f.signedSize(t, 1, 3, merkle.NodeHash(n1.Root, c))
					target.PreviousConsistency = []merkle.Hash{c}
					verifyCtx, stopObservation := context.WithCancel(ctx)
					defer stopObservation()
					observer := *store
					observer.pair.configuration.db = &observedGenerationDatabase{generationDatabase: store.pair.configuration.db, afterUpdate: stopObservation}
					fresh.store = &observer
					outcome, err := fresh.SubmitCheckpointWithResult(verifyCtx, checkpointPacket(t, fresh, target))
					require.Equal(t, HeadAdvanced, outcome)
					require.ErrorIs(t, err, ErrHeadAdvanced)
					require.ErrorIs(t, err, ErrGenerationObservationFailed)
					require.ErrorIs(t, err, context.Canceled)
					reopened, err := OpenGenerationForInspection(ctx, pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
					require.NoError(t, err)
					final, err := reopened.ExportGenerationHeads(ctx)
					require.NoError(t, err)
					require.Equal(t, []GenerationHead{{Log: 1, Size: 3, Root: target.Root}}, final.Heads)
				}
				if order == 0 {
					n2.PreviousConsistency = []merkle.Hash{c}
					require.NoError(t, v.SubmitCheckpoint(ctx, checkpointPacket(t, v, n2)))
				}
			}
		})
	}
}
