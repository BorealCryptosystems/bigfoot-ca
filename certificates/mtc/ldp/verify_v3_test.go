// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

type signedV3Fixture struct {
	r       ResponseV3
	now     time.Time
	origin  string
	source  certificate.GenericSource
	policy  certificate.GenericTrust
	signers []*cosign.Signer
	tree    *merkle.Tree
}

func (f signedV3Fixture) landmarks(t *testing.T, size uint64) []byte {
	t.Helper()
	data, err := ledger.MarshalActiveLandmarks(1, []ledger.Landmark{{Number: 1, Size: size, Expires: f.now.Add(time.Hour).Unix()}, {}}, f.now)
	require.NoError(t, err)
	return data
}

func (f signedV3Fixture) vote(t *testing.T, i int, offset time.Duration) TimedCosignature {
	t.Helper()
	ts := uint64(f.now.Add(offset).Unix())
	c := f.r.Checkpoint
	sig, err := f.signers[i].Sign(f.origin, ts, 0, c.Size, c.Root)
	require.NoError(t, err)
	return TimedCosignature{ID: f.policy.Cosigners[i].ID, Timestamp: sig.Timestamp, Signature: sig.Bytes}
}

func signedResponseV3(t *testing.T) signedV3Fixture {
	t.Helper()
	now := time.Unix(1800000000, 0).UTC()
	f := signedV3Fixture{now: now}
	f.policy = certificate.GenericTrust{
		AuthorityID: "test.example", PolicyVersion: 1, ExpiresAt: now.Add(time.Hour), MinimumValid: 2,
		Certificate: certificate.Trust{CAID: []byte{1}, LogNumber: 1, Mode: certificate.TrustDirectKey, Now: now,
			Revocation: certificate.RevocationByPolicyNotRequired, MaxRevokedRanges: 4,
			Purpose: x509.ExtKeyUsageServerAuth, DNSName: "example.test", Limits: certificate.DefaultLimits()},
	}
	var err error
	f.origin, err = certificate.LogOrigin(f.policy.Certificate.CAID, 1)
	require.NoError(t, err)
	for i, role := range []string{"issuer", "mirror"} {
		id := []byte{byte(1 + i)}
		name, err := certificate.Name(id)
		require.NoError(t, err)
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		signer, err := cosign.NewSigner(name, key)
		require.NoError(t, err)
		if i == 0 {
			f.policy.Certificate.CAPublic = signer.Public()
		}
		f.signers = append(f.signers, signer)
		f.policy.Cosigners = append(f.policy.Cosigners, certificate.PolicyCosigner{
			ID: id, Public: signer.Public(), Required: true, Role: role, Algorithm: "ML-DSA-44",
		})
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
		DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, spki, f.policy.Certificate.CAID, 1, 0, f.policy.Certificate.Limits)
	require.NoError(t, err)
	der, err := certificate.Assemble(tbs, merkle.Proof{Subtree: merkle.Interval{Start: 0, End: 1}}, f.policy.Certificate.Limits)
	require.NoError(t, err)
	f.source, err = certificate.ParseGenericSource(der, f.policy)
	require.NoError(t, err)
	f.tree, err = merkle.NewTree([][]byte{entry, []byte("companion"), []byte("extra")}, 3)
	require.NoError(t, err)
	f.r.Checkpoint = Checkpoint{Size: 3, Root: f.tree.Root()}
	f.r.Checkpoint.Signatures = []TimedCosignature{f.vote(t, 0, 0), f.vote(t, 1, -time.Second)}
	branch := func(i uint64) SubtreeProof {
		h, err := f.tree.SubtreeHash(i, i+1)
		require.NoError(t, err)
		proof, err := f.tree.ConsistencyProof(i, i+1, 3)
		require.NoError(t, err)
		return SubtreeProof{Source: merkle.Interval{Start: i, End: i + 1}, SourceRoot: h, TargetSize: 3, TargetRoot: f.r.Checkpoint.Root, Consistency: proof}
	}
	f.r.Certificate = branch(0)
	other := branch(1)
	f.r.Companion = &other
	f.r.Landmarks = f.landmarks(t, 2)
	f.r.Window, err = merkle.BuildPartition([]uint64{0, 2, 3}, f.tree.SubtreeHash)
	require.NoError(t, err)
	f.r.Snapshot = SnapshotID(f.origin, f.r)
	return f
}

func TestV3AdmissionWindow(t *testing.T) {
	f := signedResponseV3(t)
	limits := Freshness{MaxAge: time.Minute, MaxFutureSkew: 5 * time.Second}
	for _, tc := range []struct {
		name            string
		signed, elapsed time.Duration
		ok              bool
	}{
		{"beforeExpiry", -time.Minute, -time.Nanosecond, true},
		{"exactExpiry", -time.Minute, 0, false},
		{"afterExpiry", -time.Minute, time.Nanosecond, false},
		{"beforeStart", 5 * time.Second, -time.Nanosecond, false},
		{"exactStart", 5 * time.Second, 0, true},
		{"afterStart", 5 * time.Second, time.Nanosecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range 2 {
				c := f.r.Checkpoint
				c.Signatures = []TimedCosignature{f.vote(t, 0, 0), f.vote(t, 1, 0)}
				c.Signatures[i] = f.vote(t, i, tc.signed)
				votes, err := VerifiedVotes(c, f.policy, f.now.Add(tc.elapsed), limits)
				if tc.ok {
					require.NoError(t, err)
					require.Len(t, votes, 2)
				} else {
					require.ErrorIs(t, err, ErrEncoding)
					require.Nil(t, votes)
				}
			}
		})
	}
}

func TestV3AuthenticatedContinuity(t *testing.T) {
	f := signedResponseV3(t)
	check := func(r ResponseV3, h *LocalHead, want error) {
		t.Helper()
		obs, err := AuthenticateResponseV3(r, f.source, f.policy, h, f.now, Freshness{MaxAge: time.Minute}, 1024, 4)
		if want == nil {
			require.NoError(t, err)
			require.Equal(t, uint64(1), obs.Number)
		} else {
			require.ErrorIs(t, err, want)
			require.Zero(t, obs)
		}
	}
	head := func(size uint64) *LocalHead {
		root, err := f.tree.SubtreeHash(0, size)
		require.NoError(t, err)
		return &LocalHead{Size: size, Root: root}
	}
	check(f.r, nil, nil)
	check(f.r, head(1), ErrContinuityMissing)
	check(f.r, &LocalHead{Size: 1}, ErrCheckpointDivergence)
	unbound := f.r
	unbound.Certificate.SourceRoot[0] ^= 1
	unbound.Snapshot = SnapshotID(f.origin, unbound)
	check(unbound, &LocalHead{Size: 1}, ErrContinuityMissing)
	check(f.r, head(2), nil)
	check(f.r, head(3), nil)
	check(f.r, &LocalHead{}, ErrEncoding)
	check(f.r, &LocalHead{Size: merkle.MaxTreeSize + 1}, ErrEncoding)
	check(f.r, &LocalHead{Size: 4}, ErrCheckpointOlder)
	check(f.r, &LocalHead{Size: 2}, ErrCheckpointDivergence)
	expired := f.r
	expired.Checkpoint.Signatures = []TimedCosignature{f.vote(t, 0, -time.Minute), f.vote(t, 1, 0)}
	expired.Snapshot = SnapshotID(f.origin, expired)
	check(expired, head(2), ErrEncoding)
	check(expired, &LocalHead{Size: 2}, ErrCheckpointDivergence)
	expired.Window.Hashes = append([]merkle.Hash(nil), expired.Window.Hashes...)
	expired.Window.Hashes[0][0] ^= 1
	check(expired, &LocalHead{Size: 2}, ErrEncoding)
	conflict := &LocalHead{Size: 3}
	check(f.r, conflict, ErrCheckpointDivergence)
	mutate := func(change func(*ResponseV3), h *LocalHead, want error) {
		t.Helper()
		r := f.r
		change(&r)
		// Recompute the public digest so the intended semantic guard is reached.
		r.Snapshot = SnapshotID(f.origin, r)
		require.NotZero(t, r.Snapshot)
		check(r, h, want)
	}
	mutate(func(r *ResponseV3) { r.Checkpoint.Signatures = r.Checkpoint.Signatures[:1] }, conflict, ErrEncoding)
	mutate(func(r *ResponseV3) {
		r.Window.Hashes = append([]merkle.Hash(nil), r.Window.Hashes...)
		r.Window.Hashes[0][0] ^= 1
	}, head(1), ErrContinuityInvalid)
	mutate(func(r *ResponseV3) { r.Certificate.SourceRoot[0] ^= 1 }, nil, ErrEncoding)
	mutate(func(r *ResponseV3) { r.Companion = nil }, nil, ErrEncoding)
	mutate(func(r *ResponseV3) { r.Companion = &r.Certificate }, nil, ErrEncoding)
	mutate(func(r *ResponseV3) { other := *r.Companion; other.Consistency = nil; r.Companion = &other }, nil, ErrEncoding)
	mutate(func(r *ResponseV3) { r.Landmarks = f.landmarks(t, 4) }, nil, ErrEncoding)
	mutate(func(r *ResponseV3) { r.Landmarks = f.landmarks(t, 1) }, nil, ErrEncoding)
	mutate(func(r *ResponseV3) { r.Landmarks = f.landmarks(t, 1); r.Companion = nil }, nil, nil)
	mutate(func(r *ResponseV3) {
		var err error
		r.Landmarks, err = ledger.MarshalActiveLandmarks(2, []ledger.Landmark{
			{Number: 2, Size: 2, Expires: f.now.Add(time.Hour).Unix()},
			{Number: 1, Size: 1, Expires: f.now.Add(-time.Hour).Unix()},
		}, f.now)
		require.NoError(t, err)
	}, nil, ErrEncoding)
	altered := f.r
	altered.Snapshot[0] ^= 1
	check(altered, nil, ErrEncoding)
}

func TestClientV3SignedHTTPS(t *testing.T) {
	f := signedResponseV3(t)
	wire, err := MarshalResponseV3(f.r, Limits{MaxResponseBytes: 1 << 16, MaxLandmarkBytes: 1024, MaxCheckpointBytes: 1 << 15, MaxSignatures: 2, MaxProofs: 2, MaxHashesPerProof: 96})
	require.NoError(t, err)
	waiting := make(chan struct{})
	done := make(chan struct{})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wait/ldp" {
			close(waiting)
			<-r.Context().Done()
			close(done)
			return
		}
		if r.RequestURI != "/1/ldp?v=3&st=0&ed=1" {
			t.Error("noncanonical request")
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(wire)
	}))
	defer origin.Close()
	base := origin.URL + "/1/ldp"
	wait := origin.URL + "/wait/ldp"
	c, err := NewClient(RetrievalPolicy{ExperimentalOID: "1.3.6.1.4.1.64829.2.99", AllowedBaseURIs: []string{base, wait},
		AllowedCIDRs: []string{"127.0.0.1/32", "::1/128"}, TLSRootsDER: [][]byte{origin.Certificate().Raw},
		MaxURIBytes: 512, MaxResponseBytes: len(wire), MaxLandmarkBytes: 1024, MaxActiveLandmarks: 8,
		MaxProofs: 2, MaxHashesPerProof: 96, MaxSignatures: 2, TimeoutSeconds: 10, MaxCheckpointAgeSeconds: 60})
	require.NoError(t, err)
	defer c.http.CloseIdleConnections()
	q := RequestV3{Subtree: f.source.Interval}
	parsed, err := c.FetchV3(t.Context(), base, q)
	require.NoError(t, err)
	_, err = AuthenticateResponseV3(parsed, f.source, f.policy, nil, f.now, Freshness{MaxAge: time.Minute}, 1024, 4)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := c.FetchV3(ctx, wait, q); result <- err }()
	select {
	case <-waiting:
		cancel()
	case <-ctx.Done():
		t.Fatal("no request observed")
	}
	require.ErrorIs(t, <-result, context.Canceled)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("request did not release connection")
	}
}
