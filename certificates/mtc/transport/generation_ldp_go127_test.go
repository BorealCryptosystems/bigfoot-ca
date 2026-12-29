// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// All signatures, journals, cosigners, public handlers and HTTPS connections
// are real. The caller's existing worker is reused after its prior assertions.
func checkGenerationLDP(t *testing.T, source PrivateDistribution, journal *ledger.Journal, owner *worker.Worker, trust certificate.Trust, spki []byte) {
	t.Helper()
	lag, err := NewPublicDistribution(source, time.Hour, "")
	require.NoError(t, err)
	lag.LDPEnabled = true
	require.NoError(t, lag.Promote(t.Context()))
	behind := httptest.NewTLSServer(lag.Handler())
	defer behind.Close()
	live, err := NewPublicDistribution(source, time.Hour, "")
	require.NoError(t, err)
	live.LDPEnabled = true
	server := httptest.NewTLSServer(live.Handler())
	defer server.Close()
	retrieval := ldp.RetrievalPolicy{ExperimentalOID: "1.3.6.1.4.1.64829.9.1",
		AllowedBaseURIs: []string{behind.URL + "/1/ldp", server.URL + "/1/ldp"}, AllowedCIDRs: []string{"127.0.0.0/8"},
		TLSRootsDER: [][]byte{behind.Certificate().Raw, server.Certificate().Raw}, MaxURIBytes: 4096,
		MaxResponseBytes: 1 << 20, MaxLandmarkBytes: 64 << 10, MaxActiveLandmarks: 16, MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2,
		TimeoutSeconds: 300, MaxCheckpointAgeSeconds: 3600, MaxFutureSkewSeconds: 0}
	extension, err := ldp.BuildExtension(retrieval.ExperimentalOID, retrieval.AllowedBaseURIs, 2, 4096)
	require.NoError(t, err)
	document := truststate.TrustGenerationV1{FormatVersion: 1,
		Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: "ldp-network-test", CAID: source.CAID,
			CAAlgorithm: "ML-DSA-44", CAPublic: source.CAPublic.Bytes(), MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour).Unix(), Distribution: "ldp-amendment-v2", LDP: &retrieval,
		Validation: truststate.GenerationValidation{Mode: "local"}, LogRange: truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners: []truststate.GenerationCosigner{
			{ID: source.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: source.CAPublic.Bytes(), Required: true},
			{ID: source.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: source.MirrorPublic.Bytes(), Required: true}},
		MinimumValid: 2, Revocation: "not-required", Mode: trust.Mode, Purpose: trust.Purpose, DNSName: trust.DNSName, Limits: trust.Limits}
	dir := t.TempDir()
	store, err := truststate.OpenGenerationFilesForBootstrap(t.Context(), filepath.Join(dir, "configuration"), filepath.Join(dir, "anchor"), document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	wire, err := truststate.EncodeTrustGenerationV1(document, time.Now(), 1<<20)
	require.NoError(t, err)
	prepared, err := store.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(wire), Validation: document.Validation}, nil, time.Now())
	require.NoError(t, err)
	_, err = store.ApplyGeneration(t.Context(), prepared, time.Now())
	require.NoError(t, err)
	client := GenerationLDPClient{State: store.GenerationStore, LogNumber: 1, MaxPolicyBytes: 1 << 20}
	rpc, err := ldp.NewClient(retrieval)
	require.NoError(t, err)
	defer rpc.Close()
	for _, bounds := range [][2]uint64{{3, 6}, {6, 7}} {
		var tbs []byte
		now := time.Now()
		for index := bounds[0]; index < bounds[1]; index++ {
			entry, unsigned, err := certificate.BuildEntry(&x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				ExtraExtensions: []pkix.Extension{extension}}, spki, source.CAID, 1, index, trust.Limits)
			require.NoError(t, err)
			id := sha256.Sum256(append(append([]byte(nil), entry...), byte(index)))
			got, err := journal.Append(id, entry)
			require.NoError(t, err)
			require.Equal(t, index, got)
			tbs = unsigned
		}
		// The real worker publishes batches of at most two entries. Finish
		// exactly the newly appended range before allocating its landmark.
		for batch := bounds[0]; batch < bounds[1]; batch += 2 {
			progressed, err := owner.Step(t.Context())
			require.NoError(t, err)
			require.True(t, progressed)
		}
		published, err := journal.Published()
		require.NoError(t, err)
		require.Equal(t, bounds[1], published.Size)
		_, active, err := journal.ActiveLandmarks(time.Now(), 16)
		require.NoError(t, err)
		allocated := time.Unix(active[0].AllocatedAt, 0).Add(time.Hour)
		_, err = journal.AllocateLandmark(allocated, time.Hour, 2*time.Hour, certificate.EntryExpiry)
		require.NoError(t, err)
		require.NoError(t, live.Promote(t.Context()))
		left, right, err := merkle.Cover(bounds[0], bounds[1])
		require.NoError(t, err)
		interval := right
		if right.Start == right.End {
			interval = left
		}
		path, err := journal.InclusionProof(interval.Start, interval.End, bounds[1]-1)
		require.NoError(t, err)
		der, err := certificate.Assemble(tbs, merkle.Proof{Subtree: interval, Inclusion: path}, trust.Limits)
		require.NoError(t, err)
		acquired, err := client.Retrieve(t.Context(), der, nil)
		require.NoError(t, err)
		require.NotNil(t, acquired.Certificate)
		require.Equal(t, bounds[1], acquired.Distribution.Size)
		_, _, err = acquired.Subtrees.Landmark(t.Context(), time.Now())
		require.ErrorIs(t, err, truststate.ErrUnattestedLandmark)
		heads, err := store.ExportGenerationHeads(t.Context())
		require.NoError(t, err)
		require.Len(t, heads.Heads, 1)
		require.Equal(t, bounds[1], heads.Heads[0].Size)
		// Repeated acquisition keeps the exact head and uses a present empty
		// proof. The lagging real server declares 503 before the next endpoint.
		_, err = client.Retrieve(t.Context(), der, nil)
		require.NoError(t, err)
		query := ldp.RequestV2{Subtree: interval, HeadSize: bounds[1]}
		_, err = rpc.FetchV2(t.Context(), retrieval.AllowedBaseURIs[0], query)
		require.ErrorIs(t, err, ldp.ErrServerBehind)
		response, err := rpc.FetchV2(t.Context(), retrieval.AllowedBaseURIs[1], query)
		require.NoError(t, err)
		require.NotNil(t, response.Head)
		require.Empty(t, response.Head.Hashes)
		require.Equal(t, right.Start != right.End, response.Companion != nil)
		view, err := store.OpenVerifier(t.Context(), 1, nil, time.Now())
		require.NoError(t, err)
		policy, err := view.CurrentPolicy(t.Context(), time.Now())
		require.NoError(t, err)
		parsed, err := certificate.ParseGenericSource(der, policy)
		require.NoError(t, err)
		head := &ldp.LocalHead{Size: heads.Heads[0].Size, Root: heads.Heads[0].Root}
		check := func(value ldp.ResponseV2, previous *ldp.LocalHead) error {
			_, err := ldp.AuthenticateResponseV2(value, parsed, policy, previous, time.Now(), ldp.Freshness{MaxAge: time.Hour}, 64<<10, 16)
			return err
		}
		require.NoError(t, check(response, head))
		bad := response
		bad.Head = nil
		require.ErrorIs(t, check(bad, head), ldp.ErrContinuityMissing)
		bad = response
		if bad.Companion != nil {
			bad.Companion = nil
			require.Error(t, check(bad, head))
		}
		foreign := *head
		foreign.Root[0] ^= 1
		require.ErrorIs(t, check(response, &foreign), ldp.ErrCheckpointDivergence)
		bad = response
		bad.Checkpoint.Root[0] ^= 1
		require.Error(t, check(bad, head))
		require.False(t, errors.Is(check(bad, head), ldp.ErrCheckpointDivergence), "unverified signature produced a divergence alarm")
		require.NoError(t, acquired.Subtrees.Current(t.Context(), time.Now()))
	}
}
