// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestLDPIndependentCheckpointAgeLimits(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	const limit = 86400 * time.Second
	policy := certificate.GenericTrust{
		Certificate: certificate.Trust{
			CAID:      []byte{1},
			LogNumber: 1,
			Limits:    certificate.DefaultLimits(),
		},
		MinimumValid: 2,
	}
	origin, err := certificate.LogOrigin(policy.Certificate.CAID, policy.Certificate.LogNumber)
	if err != nil {
		t.Fatal(err)
	}
	var signers []*cosign.Signer
	for _, id := range [][]byte{{1}, {2}} {
		name, err := certificate.Name(id)
		if err != nil {
			t.Fatal(err)
		}
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		signer, err := cosign.NewSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, signer)
		policy.Cosigners = append(policy.Cosigners, certificate.PolicyCosigner{
			ID:        id,
			Public:    signer.Public(),
			Required:  true,
			Algorithm: "ML-DSA-44",
		})
	}
	left, right := merkle.LeafHash([]byte("left")), merkle.LeafHash([]byte("right"))
	root := merkle.NodeHash(left, right)
	interval := merkle.Interval{Start: 1, End: 2}
	for _, tc := range []struct {
		name             string
		caAge, mirrorAge time.Duration
		allowed          bool
	}{
		{"ca at limit", limit, time.Second, true},
		{"mirror at limit", time.Second, limit, true},
		{"ca expired", limit + time.Second, time.Second, false},
		{"mirror expired", time.Second, limit + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := Response{
				Checkpoint: Checkpoint{Root: root, Size: 2},
				Proofs: []SubtreeProof{{
					Source:      interval,
					SourceRoot:  right,
					TargetSize:  2,
					TargetRoot:  root,
					Consistency: []merkle.Hash{left},
				}},
			}
			for i, age := range []time.Duration{tc.caAge, tc.mirrorAge} {
				signed, err := signers[i].Sign(origin, uint64(now.Add(-age).Unix()), 0, 2, root)
				if err != nil {
					t.Fatal(err)
				}
				response.Checkpoint.Signatures = append(response.Checkpoint.Signatures, TimedCosignature{
					ID:        policy.Cosigners[i].ID,
					Timestamp: signed.Timestamp,
					Signature: signed.Bytes,
				})
			}
			if err := VerifyChain(response, interval, right); err != nil {
				t.Fatal(err)
			}
			// A valid proof from a less restrictive deployment still has
			// to satisfy the relying party's own age limit for each signer.
			if err := verifyCheckpoint(response.Checkpoint, policy, now, Freshness{MaxAge: 2 * limit}); err != nil {
				t.Fatal(err)
			}
			err := verifyCheckpoint(response.Checkpoint, policy, now, Freshness{MaxAge: limit})
			if (err == nil) != tc.allowed {
				t.Fatalf("checkpoint error=%v, want allowed=%t", err, tc.allowed)
			}
		})
	}
}

func TestLDPVotesV3(t *testing.T) {
	now := time.Unix(1800000000, 0)
	policy := certificate.GenericTrust{Certificate: certificate.Trust{CAID: []byte{1}, LogNumber: 1, Limits: certificate.DefaultLimits()}, MinimumValid: 2}
	policy.Certificate.Limits.MaxCosignatures = 4
	origin, err := certificate.LogOrigin(policy.Certificate.CAID, 1)
	if err != nil {
		t.Fatal(err)
	}
	c := Checkpoint{Size: 7, Root: merkle.LeafHash([]byte("statement"))}
	var signers []*cosign.Signer
	for i := range 3 {
		id := []byte{byte(i + 1)}
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		name, err := certificate.Name(id)
		if err != nil {
			t.Fatal(err)
		}
		s, err := cosign.NewSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, s)
		policy.Cosigners = append(policy.Cosigners, certificate.PolicyCosigner{ID: id, Public: s.Public(), Required: i < 2, Algorithm: "ML-DSA-44"})
	}
	vote := func(i int, offset int64) TimedCosignature {
		ts := uint64(now.Unix() + offset)
		sig, err := signers[i].Sign(origin, ts, 0, c.Size, c.Root)
		if err != nil {
			t.Fatal(err)
		}
		return TimedCosignature{ID: policy.Cosigners[i].ID, Timestamp: ts, Signature: sig.Bytes}
	}
	a, b, optional := vote(0, 0), vote(1, 0), vote(2, 0)
	bad := vote(2, 0)
	bad.Signature[0] ^= 1
	short := optional
	short.Signature = short.Signature[:20]
	zero := optional
	zero.Timestamp = 0
	for _, tc := range []struct {
		name  string
		votes []TimedCosignature
		count int
	}{
		{"valid", []TimedCosignature{a, b, optional}, 3}, {"old", []TimedCosignature{a, b, vote(2, -61)}, 2},
		{"future", []TimedCosignature{a, b, vote(2, 1)}, 2}, {"bad", []TimedCosignature{a, b, bad}, 2},
		{"required", []TimedCosignature{a, optional}, 0}, {"short", []TimedCosignature{a, b, short}, 0},
		{"duplicate", []TimedCosignature{a, b, b}, 0}, {"order", []TimedCosignature{b, a}, 0},
		{"required-at-expiry", []TimedCosignature{a, vote(1, -60), optional}, 0},
		{"required-future", []TimedCosignature{a, vote(1, 1), optional}, 0},
		{"all-expired", []TimedCosignature{vote(0, -60), vote(1, -61)}, 0},
		{"zero", []TimedCosignature{a, b, zero}, 0}, {"insufficient", []TimedCosignature{a}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.Signatures = tc.votes
			f := Freshness{MaxAge: time.Minute}
			count := tc.count
			switch tc.name {
			case "old", "required-at-expiry":
				count = 3
			case "all-expired":
				count = 2
			}
			indices, err := ComparisonVotes(c, policy, now, f)
			if (err == nil) != (count > 0) || len(indices) != count {
				t.Fatalf("comparison votes %v error %v", indices, err)
			}
			for i, index := range indices {
				if index != i {
					t.Fatalf("comparison index %d at %d", index, i)
				}
			}
			times, err := VerifiedVotes(c, policy, now, f)
			if (err == nil) != (tc.count > 0) || len(times) != tc.count {
				t.Fatalf("votes %d error %v", len(times), err)
			}
		})
	}
}
