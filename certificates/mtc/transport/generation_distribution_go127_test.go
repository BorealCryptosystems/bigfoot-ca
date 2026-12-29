// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

// Reuses the real guard, mirror, worker, journal, distribution handler and
// mTLS fixture. Only the relying party's new-instance trust store is separate.
func checkGenerationPrivateDistribution(t *testing.T, transport DistributionClient, trust certificate.Trust, firstDER []byte) func([]byte) {
	t.Helper()
	document := truststate.TrustGenerationV1{
		FormatVersion: 1,
		Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: "network-test",
			CAID: trust.CAID, CAAlgorithm: "ML-DSA-44", CAPublic: trust.CAPublic.Bytes(), MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour).Unix(),
		Distribution: "c2sp-private", Validation: truststate.GenerationValidation{Mode: "local"},
		LogRange: truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners: []truststate.GenerationCosigner{
			{ID: trust.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: trust.CAPublic.Bytes(), Required: true},
			{ID: trust.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: trust.MirrorPublic.Bytes(), Required: true},
		},
		MinimumValid: 2, Revocation: "not-required", Mode: trust.Mode,
		Purpose: trust.Purpose, DNSName: trust.DNSName, Limits: trust.Limits,
	}
	dir := t.TempDir()
	state, err := truststate.OpenGenerationFilesForBootstrap(t.Context(), filepath.Join(dir, "configuration"),
		filepath.Join(dir, "anchor"), document.Instance, transport.MaxPolicyBytes, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, state.Close()) })
	apply := func() {
		t.Helper()
		wire, err := truststate.EncodeTrustGenerationV1(document, time.Now().UTC(), transport.MaxPolicyBytes)
		require.NoError(t, err)
		prepared, err := state.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{
			PolicyVersion: document.PolicyVersion, Digest: sha256.Sum256(wire), Validation: document.Validation,
		}, nil, time.Now().UTC())
		require.NoError(t, err)
		_, err = state.ApplyGeneration(t.Context(), prepared, time.Now().UTC())
		require.NoError(t, err)
	}
	apply()
	client := GenerationDistributionClient{State: state.GenerationStore, RPC: transport.RPC, LogNumber: 1,
		Limits: GenerationDistributionLimits{
			MaxCheckpointBytes: transport.MaxCheckpointBytes, MaxLandmarkBytes: transport.MaxLandmarkBytes,
			MaxActiveLandmarks: transport.MaxActiveLandmarks, MaxTileRequests: transport.MaxTileRequests,
			MaxPolicyBytes: transport.MaxPolicyBytes, MaxCheckpointAge: transport.MaxCheckpointAge, MaxFutureSkew: transport.MaxFutureSkew,
		}}
	first, err := client.FetchTrustedSubtree(t.Context(), 0, nil)
	require.NoError(t, err)
	_, err = first.VerifyRelative(t.Context(), firstDER, time.Now().UTC())
	require.NoError(t, err)
	_, err = first.VerifyRelativeForLifecycle(t.Context(), firstDER, time.Now().UTC())
	require.NoError(t, err)
	head, err := state.ExportGenerationHeads(t.Context())
	require.NoError(t, err)
	require.Len(t, head.Heads, 1)
	require.Equal(t, uint64(1), head.Heads[0].Size)
	for _, modify := range []func(*GenerationDistributionClient){
		func(c *GenerationDistributionClient) { c.Limits.MaxCheckpointBytes = 1 },
		func(c *GenerationDistributionClient) { c.Limits.MaxLandmarkBytes = 1 },
		func(c *GenerationDistributionClient) { c.Limits.MaxTileRequests = 0 },
		func(c *GenerationDistributionClient) { c.Limits.MaxActiveLandmarks = 257 },
		func(c *GenerationDistributionClient) { c.LogNumber = 2 },
	} {
		bad := client
		modify(&bad)
		_, err := bad.FetchTrustedSubtree(t.Context(), 0, nil)
		require.Error(t, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = client.FetchTrustedSubtree(ctx, 0, nil)
	require.ErrorIs(t, err, context.Canceled)
	return func(secondDER []byte) {
		second, err := client.FetchTrustedSubtree(t.Context(), 2, nil)
		require.NoError(t, err)
		_, err = second.VerifyRelative(t.Context(), secondDER, time.Now().UTC())
		require.NoError(t, err)
		require.NoError(t, first.Current(t.Context(), time.Now().UTC()), "monotonic head advance invalidated an old proof")
		head, err := state.ExportGenerationHeads(t.Context())
		require.NoError(t, err)
		require.Equal(t, uint64(3), head.Heads[0].Size)
		snapshot, err := state.ReadGeneration(t.Context(), time.Now().UTC())
		require.NoError(t, err)
		require.Empty(t, snapshot.Document.Logs, "temporary roots became durable")

		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		other := append([]byte(nil), trust.MirrorID...)
		other[len(other)-1]++
		document.PolicyVersion++
		document.Cosigners = append(document.Cosigners, truststate.GenerationCosigner{ID: other, Role: "witness",
			Algorithm: "ML-DSA-44", Public: key.Public().(*mldsa.PublicKey).Bytes(), Required: true})
		document.MinimumValid, document.Limits.MaxCosignatures = 3, 3
		apply()
		_, err = client.FetchTrustedSubtree(t.Context(), 2, nil)
		require.Error(t, err, "network consumer silently reduced quorum to CA+mirror")
		require.ErrorIs(t, second.Current(t.Context(), time.Now().UTC()), truststate.ErrGenerationChanged)
		document.PolicyVersion++
		document.Distribution = "none"
		apply()
		_, err = client.FetchTrustedSubtree(t.Context(), 2, nil)
		require.Error(t, err, "none mode acquired over C2SP")
		require.False(t, errors.Is(err, truststate.ErrGenerationIncomplete), "a mode refusal must not tear trust")
	}
}
