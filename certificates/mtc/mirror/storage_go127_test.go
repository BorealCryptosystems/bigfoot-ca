// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package mirror

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

type storageFixture struct {
	replica                    *Replica
	ca, mirror                 *cosign.Signer
	logPath, statePath, origin string
	candidate                  checkpoint.Candidate
	records                    []ledger.Record
	caSignature                cosign.Signature
	applyClaim                 effect.Claim
	applyReply                 []byte
}

func newStorageFixture(t *testing.T) *storageFixture {
	t.Helper()
	return newStorageFixtureMode(t, true)
}
func newStorageFixtureMode(t *testing.T, fenced bool) *storageFixture {
	t.Helper()
	dir := t.TempDir()
	fixture := &storageFixture{
		logPath:   filepath.Join(dir, "log.db"),
		statePath: filepath.Join(dir, "state.db"),
		origin:    "oid/1.3.6.1.4.1.32473.1.0.0",
	}
	for _, role := range []struct {
		name   string
		target **cosign.Signer
	}{
		{"oid/1.3.6.1.4.1.32473.1", &fixture.ca},
		{"oid/1.3.6.1.4.1.32473.2", &fixture.mirror},
	} {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		signer, err := cosign.NewSigner(role.name, key)
		if err != nil {
			t.Fatal(err)
		}
		*role.target = signer
	}
	fixture.reopen(t)
	t.Cleanup(func() {
		if err := fixture.replica.Close(); err != nil {
			t.Error(err)
		}
	})
	if fenced {
		if err := fixture.replica.EnableFencedProtocol(); err != nil {
			t.Fatal(err)
		}
	}
	wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("issued")})
	if err != nil {
		t.Fatal(err)
	}
	fixture.candidate = checkpoint.Candidate{
		State:        checkpoint.State{Origin: fixture.origin, Size: 1, Root: merkle.LeafHash(wire)},
		PreviousRoot: merkle.EmptyHash(),
	}
	fixture.records = []ledger.Record{{RequestID: [32]byte{1}, Wire: wire}}
	fixture.caSignature, err = fixture.ca.Sign(fixture.origin, 42, 0, 1, fixture.candidate.Root)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := ApplyDigest(fixture.candidate, fixture.records, nil, fixture.caSignature)
	if err != nil {
		t.Fatal(err)
	}
	fixture.applyClaim = effect.Claim{Generation: 1, ID: [32]byte{2}, Digest: digest, Kind: ApplyEffectKind}
	if fenced {
		fixture.applyReply, err = fixture.replica.ApplyFenced(fixture.applyClaim, fixture.candidate, fixture.records, nil, fixture.caSignature)
	} else {
		_, err = fixture.replica.Apply(fixture.candidate, fixture.records, nil, fixture.caSignature)
	}
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}
func (f *storageFixture) reopen(t *testing.T) {
	t.Helper()
	replica, err := Open(f.logPath, f.statePath, f.origin, f.ca.PublicName(), f.ca.Public(), f.mirror, 4, 4)
	if err != nil {
		t.Fatal(err)
	}
	f.replica = replica
}
func (f *storageFixture) snapshot(t *testing.T) effect.PublicSnapshot {
	t.Helper()
	_, signature, found, err := f.replica.LatestSignature()
	if err != nil || !found {
		t.Fatalf("missing real mirror signature: %v", err)
	}
	caDigest, err := cosign.SignatureDigest(f.caSignature)
	if err != nil {
		t.Fatal(err)
	}
	mirrorDigest, err := cosign.SignatureDigest(signature)
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.candidate.ID()
	if err != nil {
		t.Fatal(err)
	}
	proof := effect.PublicCheckpointProof{
		Version: 3, CandidateID: id, Candidate: f.candidate,
		CASignatureDigest: caDigest, MirrorSignatureDigest: mirrorDigest,
	}
	// Public input identifiers from the upstream coordination contract. This
	// component test exercises the mirror's receipt, not the upstream registry.
	for i := range proof.EffectIDs {
		proof.EffectIDs[i][0] = byte(i + 10)
	}
	note, err := f.replica.CheckpointNote()
	if err != nil {
		t.Fatal(err)
	}
	claim, err := effect.PublicPromotionClaim(1, effect.PublicMirrorPromotionKind, proof, note)
	if err != nil {
		t.Fatal(err)
	}
	return effect.PublicSnapshot{Version: 2, Claim: claim, Proof: proof, Note: note, PromotedAt: time.Unix(100, 0).UTC()}
}

func TestMirrorSnapshotPersistsExactReceipt(t *testing.T) {
	f := newStorageFixture(t)
	expected := f.snapshot(t)
	stored, reply, err := f.replica.StorePublicSnapshotFenced(expected)
	if err != nil {
		t.Fatal(err)
	}
	original, err := expected.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := stored.Marshal()
	if err != nil || !bytes.Equal(wire, original) {
		t.Fatalf("stored snapshot changed: %v", err)
	}
	if err := f.replica.Close(); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	got, found, err := f.replica.PublicSnapshot()
	if err != nil || !found {
		t.Fatalf("snapshot unavailable: %v", err)
	}
	wire, err = got.Marshal()
	if err != nil || !bytes.Equal(wire, original) {
		t.Fatalf("reopened snapshot changed: %v", err)
	}
	again, err := f.replica.ApplyFenced(f.applyClaim, f.candidate, f.records, nil, f.caSignature)
	if err != nil || !bytes.Equal(again, f.applyReply) {
		t.Fatalf("apply reply changed: %v", err)
	}
	retry := expected
	retry.PromotedAt = retry.PromotedAt.Add(time.Hour)
	stored, again, err = f.replica.StorePublicSnapshotFenced(retry)
	if err != nil || !bytes.Equal(reply, again) || !stored.PromotedAt.Equal(expected.PromotedAt) {
		t.Fatalf("duplicate promotion replaced original: %v", err)
	}
	changed := expected
	changed.Note = append(bytes.Clone(expected.Note), byte('x'))
	changed.Claim, err = effect.PublicPromotionClaim(1, effect.PublicMirrorPromotionKind, changed.Proof, changed.Note)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.replica.StorePublicSnapshotFenced(changed); !errors.Is(err, effect.ErrConflict) {
		t.Fatalf("different note replaced publication: %v", err)
	}
	got, found, err = f.replica.PublicSnapshot()
	if err != nil || !found || !bytes.Equal(got.Note, expected.Note) {
		t.Fatalf("refusal modified publication: %v", err)
	}
}

func TestMirrorPublishedProofSurvivesPendingCheckpoint(t *testing.T) {
	f := newStorageFixture(t)
	expected := f.snapshot(t)
	if _, _, err := f.replica.StorePublicSnapshotFenced(expected); err != nil {
		t.Fatal(err)
	}
	second, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("next")})
	if err != nil {
		t.Fatal(err)
	}
	tree, err := merkle.NewTree([][]byte{f.records[0].Wire, second}, 4)
	if err != nil {
		t.Fatal(err)
	}
	next := checkpoint.Candidate{
		State:        checkpoint.State{Origin: f.origin, Size: 2, Root: tree.Root()},
		PreviousSize: 1, PreviousRoot: f.candidate.Root,
	}
	proof, err := tree.ConsistencyProof(0, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := f.ca.Sign(f.origin, 43, 0, 2, next.Root)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.replica.StageCheckpoint(next, proof, signature); err != nil {
		t.Fatal(err)
	}
	if err := f.replica.Close(); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	got, found, err := f.replica.PublicSnapshot()
	if err != nil || !found || !bytes.Equal(got.Note, expected.Note) {
		t.Fatalf("pending checkpoint hid publication: %v", err)
	}
	if err := f.replica.VerifyPublicCandidate(expected.Proof.Candidate); err != nil {
		t.Fatal(err)
	}
	tile, err := f.replica.Tile(0, 0, 1)
	if err != nil || !bytes.Equal(tile, f.candidate.Root[:]) {
		t.Fatalf("historical partial tile unavailable: %v", err)
	}
	bundle, err := f.replica.EntryBundle(0, 1)
	if err != nil || len(bundle) != len(f.records[0].Wire)+2 || !bytes.Equal(bundle[2:], f.records[0].Wire) {
		t.Fatalf("published entry bundle unavailable: %v", err)
	}
	if _, err := f.replica.Tile(0, 0, 2); !errors.Is(err, ErrReplica) {
		t.Fatalf("pending tile was published: %v", err)
	}
	if _, err := f.replica.EntryBundleLimited(0, 1, len(bundle)-1); !errors.Is(err, ErrReplica) {
		t.Fatalf("response budget ignored: %v", err)
	}
}

func TestMirrorCorruptStoreFailsWithoutReplacingResults(t *testing.T) {
	for _, mode := range []string{"oversize-state", "missing-receipt", "corrupt-snapshot"} {
		t.Run(mode, func(t *testing.T) {
			f := newStorageFixture(t)
			snapshot := f.snapshot(t)
			if _, _, err := f.replica.StorePublicSnapshotFenced(snapshot); err != nil {
				t.Fatal(err)
			}
			limits := database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: effect.MaxPublicSnapshotBytes + 1}
			if err := f.replica.state.Modify(context.Background(), limits, func(tx database.WriteTransaction) error {
				switch mode {
				case "oversize-state":
					return tx.Set(metaBucket, currentKey, make([]byte, limits.MaxValueBytes))
				case "missing-receipt":
					return tx.Del([]byte("fenced-effects-v2"), snapshot.Claim.ID[:])
				default:
					return tx.Set([]byte("public-snapshot-v2"), []byte("current"), []byte("invalid"))
				}
			}); err != nil {
				t.Fatal(err)
			}
			if mode == "oversize-state" {
				if _, err := f.replica.State(); !errors.Is(err, database.ErrRecordTooLarge) {
					t.Fatalf("lost size diagnostic: %v", err)
				}
				if err := f.replica.Close(); err != nil {
					t.Fatal(err)
				}
				opened, err := Open(f.logPath, f.statePath, f.origin, f.ca.PublicName(), f.ca.Public(), f.mirror, 4, 4)
				if opened != nil {
					_ = opened.Close()
					t.Fatal("corrupt state opened")
				}
				if !errors.Is(err, database.ErrRecordTooLarge) {
					t.Fatalf("open lost size diagnostic: %v", err)
				}
				// Both constructor handles must have been released; repair only this fixture.
				db, err := openMirrorStore(f.statePath)
				if err != nil {
					t.Fatal(err)
				}
				err = db.Modify(context.Background(), limits, func(tx database.WriteTransaction) error {
					return tx.Set(metaBucket, currentKey, encodeState(f.candidate.State))
				})
				if closeErr := db.Close(); err != nil || closeErr != nil {
					t.Fatal(errors.Join(err, closeErr))
				}
				f.reopen(t)
			} else {
				if _, found, err := f.replica.PublicSnapshot(); found || !errors.Is(err, effect.ErrCorrupt) {
					t.Fatalf("invalid publication accepted: found=%v err=%v", found, err)
				}
			}
			result, found, err := f.replica.LookupEffect(f.applyClaim.ID)
			if err != nil || !found || !result.Complete || !bytes.Equal(result.Bytes, f.applyReply) {
				t.Fatalf("corruption modified independent completed result: %v", err)
			}
		})
	}
}

func TestMirrorPublicationRollback(t *testing.T) {
	f := newStorageFixture(t)
	snapshot := f.snapshot(t)
	stopped := errors.New("abort publication transaction")
	err := f.replica.write(func(tx database.WriteTransaction) error {
		if _, err := effect.WritePublicSnapshotTransaction(tx, snapshot); err != nil {
			return err
		}
		return stopped
	})
	if !errors.Is(err, stopped) {
		t.Fatalf("lost rollback cause: %v", err)
	}
	if _, found, err := f.replica.PublicSnapshot(); err != nil || found {
		t.Fatalf("partial snapshot survived: %v", err)
	}
	if _, found, err := f.replica.LookupEffect(snapshot.Claim.ID); err != nil || found {
		t.Fatalf("partial receipt survived: %v", err)
	}
	if _, _, err := f.replica.StorePublicSnapshotFenced(snapshot); err != nil {
		t.Fatalf("rollback left a reservation: %v", err)
	}
}

func TestMirrorFencedSubtreeAndRefresh(t *testing.T) {
	f := newStorageFixture(t)
	snapshot := f.snapshot(t)
	if _, _, err := f.replica.StorePublicSnapshotFenced(snapshot); err != nil {
		t.Fatal(err)
	}
	_, reference, found, err := f.replica.LatestSignature()
	if err != nil || !found {
		t.Fatal(err)
	}
	digest, err := SubtreeDigest(f.candidate.State, reference, 0, 1, f.candidate.Root, nil)
	if err != nil {
		t.Fatal(err)
	}
	claim := effect.Claim{Generation: 1, ID: [32]byte{3}, Digest: digest, Kind: SubtreeEffectKind}
	reply, err := f.replica.SignSubtreeFenced(claim, f.candidate.State, reference, 0, 1, f.candidate.Root, nil)
	if err != nil {
		t.Fatal(err)
	}
	var result fencedSignatureResponse
	if err := json.Unmarshal(reply, &result); err != nil {
		t.Fatal(err)
	}
	if result.Claim != claim || !result.Found || result.State != f.candidate.State {
		t.Fatal("subtree receipt identity changed")
	}
	if err := cosign.Verify(f.mirror.Public(), result.Signature, f.origin, 0, 1, f.candidate.Root); err != nil {
		t.Fatal(err)
	}
	if err := f.replica.Close(); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	again, err := f.replica.SignSubtreeFenced(claim, f.candidate.State, reference, 0, 1, f.candidate.Root, nil)
	if err != nil || !bytes.Equal(reply, again) {
		t.Fatalf("subtree receipt changed: %v", err)
	}
	wrong := f.candidate.Root
	wrong[0] ^= 1
	if _, err := f.replica.SignSubtreeFenced(claim, f.candidate.State, reference, 0, 1, wrong, nil); !errors.Is(err, ErrReplica) {
		t.Fatalf("wrong subtree admitted: %v", err)
	}
	ca, err := f.ca.Sign(f.origin, 100, 0, 1, f.candidate.Root)
	if err != nil {
		t.Fatal(err)
	}
	caDigest, err := cosign.SignatureDigest(ca)
	if err != nil {
		t.Fatal(err)
	}
	refresh := effect.PublicRefresh{Proof: snapshot.Proof, Period: 100, CASignatureDigest: caDigest}
	refreshClaim, err := refresh.Claim(1, effect.PublicMirrorRefreshKind)
	if err != nil {
		t.Fatal(err)
	}
	refreshed, err := f.replica.RefreshPublicCheckpoint(refresh, refreshClaim, ca)
	if err != nil {
		t.Fatal(err)
	}
	var signature cosign.Signature
	if err := json.Unmarshal(refreshed, &signature); err != nil {
		t.Fatal(err)
	}
	if err := cosign.Verify(f.mirror.Public(), signature, f.origin, 0, 1, f.candidate.Root); err != nil {
		t.Fatal(err)
	}
	again, err = f.replica.RefreshPublicCheckpoint(refresh, refreshClaim, ca)
	if err != nil || !bytes.Equal(refreshed, again) {
		t.Fatalf("refresh result changed: %v", err)
	}
	if _, err := f.replica.RefreshPublicCheckpoint(refresh, refreshClaim, f.caSignature); !errors.Is(err, ErrReplica) {
		t.Fatalf("wrong CA signature accepted for refresh: %v", err)
	}
	current, found, err := f.replica.PublicSnapshot()
	if err != nil || !found || !bytes.Equal(current.Note, snapshot.Note) {
		t.Fatalf("refresh replaced published history: %v", err)
	}
}

func TestMirrorLocalRefreshUsesVerifiedStoredPair(t *testing.T) {
	f := newStorageFixtureMode(t, false)
	original, err := f.replica.CheckpointNote()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := f.ca.Sign(f.origin, uint64(time.Now().Unix()), 0, 1, f.candidate.Root)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := f.replica.RefreshLocalCheckpoint(context.Background(), f.candidate.State, ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := cosign.Verify(f.mirror.Public(), signature, f.origin, 0, 1, f.candidate.Root); err != nil {
		t.Fatal(err)
	}
	again, err := f.replica.RefreshLocalCheckpoint(context.Background(), f.candidate.State, ca)
	if err != nil || !bytes.Equal(signature.Bytes, again.Bytes) || signature.Timestamp != again.Timestamp {
		t.Fatalf("local refresh changed cached result: %v", err)
	}
	if note, refreshed, err := f.replica.PublicCheckpointNote(); err != nil || !refreshed || len(note) == 0 {
		t.Fatalf("refresh not exposed: %v", err)
	}
	note, err := f.replica.CheckpointNote()
	if err != nil || !bytes.Equal(note, original) {
		t.Fatalf("local refresh replaced original: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.replica.RefreshLocalCheckpoint(canceled, f.candidate.State, ca); err == nil {
		t.Fatal("canceled refresh accepted")
	}
}

// Keep the control store available while the separate NoSQL journal is
// closed. A valid proof must not be blamed for a local read failure.
func TestStageCheckpointJournalUnavailable(t *testing.T) {
	f := newStorageFixtureMode(t, false)
	dir := t.TempDir()
	logPath, statePath := filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db")
	open := func() *Replica {
		t.Helper()
		r, err := Open(logPath, statePath, f.origin, f.ca.PublicName(), f.ca.Public(), f.mirror, 4, 4)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := open()
	defer func() {
		if r != nil {
			if err := r.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	closeJournal := func() {
		t.Helper()
		if err := r.log.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := r.log.State(); err == nil {
			t.Fatal("closed journal remained readable")
		}
	}
	reopen := func() {
		t.Helper()
		r.log = nil // already closed
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		r = open()
	}
	technical := func(err error) {
		t.Helper()
		if err == nil || errors.Is(err, ErrReplica) {
			t.Fatalf("expected journal failure, got %v", err)
		}
	}
	closeJournal()
	technical(r.StageCheckpoint(f.candidate, nil, f.caSignature))
	reopen()
	if _, _, pending, err := r.Pending(); err != nil || pending {
		t.Fatalf("uncommitted checkpoint: pending=%t, err=%v", pending, err)
	}
	if err := r.StageCheckpoint(f.candidate, nil, f.caSignature); err != nil {
		t.Fatal(err)
	}
	closeJournal()
	_, _, _, err := r.Pending()
	technical(err)
	entries := [][]byte{f.records[0].Wire}
	_, _, _, err = r.AddPackage(1, 0, entries, nil)
	technical(err)
	reopen()
	if _, next, pending, err := r.Pending(); err != nil || !pending || next != 0 {
		t.Fatalf("pending=%t, next=%d, err=%v", pending, next, err)
	}
	if _, next, done, err := r.AddPackage(1, 0, entries, nil); err != nil || !done || next != 1 {
		t.Fatalf("done=%t, next=%d, err=%v", done, next, err)
	}
}
