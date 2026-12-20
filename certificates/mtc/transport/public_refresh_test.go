// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestPublicRefreshIndependentTimestamps(t *testing.T) {
	proof := effect.PublicCheckpointProof{
		Version: 3,
		Candidate: checkpoint.Candidate{
			State: checkpoint.State{
				Origin: "oid/1.3.6.1.4.1.32473.1.0.1",
				Size:   1,
				Root:   merkle.Hash{1},
			},
			PreviousRoot: merkle.EmptyHash(),
		},
		CASignatureDigest:     [32]byte{1},
		MirrorSignatureDigest: [32]byte{2},
	}
	for i := range proof.EffectIDs {
		proof.EffectIDs[i][0] = byte(i + 1)
	}
	id, err := proof.Candidate.ID()
	if err != nil {
		t.Fatal(err)
	}
	proof.CandidateID = id
	refresh := effect.PublicRefresh{
		Proof:             proof,
		Period:            100,
		CASignatureDigest: [32]byte{3},
	}
	claim, err := refresh.Claim(1, effect.PublicMirrorRefreshKind)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []struct {
		generation uint64
		kind       byte
		period     int64
	}{
		{2, effect.PublicMirrorRefreshKind, 100},
		{1, effect.PublicCARefreshKind, 100},
		{1, effect.PublicMirrorRefreshKind, 101},
	} {
		next := refresh
		next.Period = other.period
		if other.kind == effect.PublicCARefreshKind {
			next.CASignatureDigest = [32]byte{}
		}
		otherClaim, err := next.Claim(other.generation, other.kind)
		if err != nil || claim.ID == otherClaim.ID || claim.Digest == otherClaim.Digest {
			t.Fatal("distinct signing effects shared an identity")
		}
	}
	if _, err := refresh.Claim(1, effect.PublicCAPromotionKind); err == nil {
		t.Fatal("a publication claim cannot authorize a signature")
	}
	sign := func(name string, timestamp uint64) (*mldsa.PublicKey, cosign.Signature) {
		t.Helper()
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		signer, err := cosign.NewSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		state := proof.Candidate.State
		sig, err := signer.Sign(state.Origin, timestamp, 0, state.Size, state.Root)
		if err != nil {
			t.Fatal(err)
		}
		return signer.Public(), sig
	}
	caPublic, ca := sign("oid/1.3.6.1.4.1.32473.1", 110)
	mirrorPublic, mirror := sign("oid/1.3.6.1.4.1.32473.2", 114)
	refresh.CASignatureDigest, err = cosign.SignatureDigest(ca)
	if err != nil {
		t.Fatal(err)
	}
	claim, err = refresh.Claim(1, effect.PublicMirrorRefreshKind)
	if err != nil {
		t.Fatal(err)
	}
	pair := confirmedRefresh{
		Claim:  claim,
		Period: refresh.Period,
		CA:     ca,
		Mirror: mirror,
	}
	evaluate := func(signed confirmedRefresh, base effect.PublicCheckpointProof, now time.Time) (*publicSnapshot, error) {
		return signed.snapshot(base, ca.Name, mirror.Name, caPublic, mirrorPublic, now, 10*time.Second)
	}
	valid, err := evaluate(pair, proof, time.Unix(120, 0))
	if err != nil || valid.promotedAt.Unix() != 110 || valid.state != proof.Candidate.State {
		t.Fatalf("valid asynchronous signatures were rejected: %v", err)
	}
	for _, instant := range []time.Time{time.Unix(113, 0), time.Unix(120, 1)} {
		if _, err := evaluate(pair, proof, instant); err == nil {
			t.Fatalf("accepted future or expired signature at %v", instant)
		}
	}
	bad := proof
	bad.Candidate.Root[0] ^= 1
	bad.CandidateID, err = bad.Candidate.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evaluate(pair, bad, time.Unix(115, 0)); err == nil {
		t.Fatal("accepted a different confirmed root")
	}
	partial := pair
	partial.Mirror = cosign.Signature{}
	if _, err := evaluate(partial, proof, time.Unix(115, 0)); err == nil {
		t.Fatal("accepted a missing mirror signature")
	}
	var slot atomic.Pointer[publicSnapshot]
	base := effect.PublicSnapshot{Proof: proof, PromotedAt: time.Unix(100, 0)}
	if err := restoreBase(&slot, base, time.Hour); err != nil || slot.Load() != nil {
		t.Fatal("stale base became visible")
	}
	slot.Store(valid)
	if err := restoreBase(&slot, base, time.Hour); err != nil || slot.Load() != valid {
		t.Fatal("restore replaced a refreshed pair with its base")
	}
}
