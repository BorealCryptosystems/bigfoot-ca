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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Reuses the real guard, mirror, worker, journal, distribution handler and
// mTLS fixture. Only the relying party's new-instance trust store is separate.
func checkGenerationPrivateDistribution(t *testing.T, transport DistributionClient, trust certificate.Trust, firstDER []byte, probe *c2spProbe, signers ...*cosign.Signer) func([]byte) {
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
	firstRoot := head.Heads[0].Root
	// Preserve the first live checkpoint across an approved activation.
	document.PolicyVersion++
	document.Continuity = &truststate.ContinuityPolicy{Sources: []string{"c2sp-private"}, AllowBootstrap: true, MaxAgeSeconds: 3600, FutureSkewSeconds: 60}
	apply()
	first, err = client.FetchTrustedSubtree(t.Context(), 0, nil)
	require.NoError(t, err)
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

		before, checkpoints := probe.data.Load(), probe.checkpoints.Load()
		older := signedC2SPTarget(t, trust.CAID, 1, firstRoot, signers...)
		probe.note.Store(&older)
		_, err = client.FetchTrustedSubtree(t.Context(), 0, nil)
		require.ErrorIs(t, err, truststate.ErrOlderCheckpoint)
		require.Greater(t, probe.checkpoints.Load(), checkpoints)
		require.Equal(t, before, probe.data.Load(), "requested tiles or landmarks for an older target")
		probe.note.Store(nil)
		require.NoError(t, second.Current(t.Context(), time.Now().UTC()))
		for _, forkScenario := range []string{"private_signed_fork", "private_optional_fork", "private_age", "private_already_expired"} {
			t.Run(forkScenario, func(t *testing.T) {
				dir := t.TempDir()
				config, anchor := filepath.Join(dir, "configuration"), filepath.Join(dir, "anchor")
				policy := document
				policy.PolicyVersion = 1
				var optional *cosign.Signer
				if forkScenario == "private_optional_fork" {
					key, e := mldsa.GenerateKey(mldsa.MLDSA44())
					require.NoError(t, e)
					other := append([]byte(nil), trust.MirrorID...)
					other[len(other)-1]++
					name, e := certificate.Name(other)
					require.NoError(t, e)
					optional, e = cosign.NewSigner(name, key)
					require.NoError(t, e)
					policy.Cosigners = append(policy.Cosigners, truststate.GenerationCosigner{ID: other, Role: "witness", Algorithm: "ML-DSA-44", Public: optional.Public().Bytes()})
					policy.Limits.MaxCosignatures = 3
				}
				otherState, err := truststate.OpenGenerationFilesForBootstrap(t.Context(), config, anchor, policy.Instance, transport.MaxPolicyBytes, time.Second)
				require.NoError(t, err)
				wire, err := truststate.EncodeTrustGenerationV1(policy, time.Now(), transport.MaxPolicyBytes)
				require.NoError(t, err)
				pending, err := otherState.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{
					PolicyVersion: 1, Digest: sha256.Sum256(wire), Validation: policy.Validation,
				}, nil, time.Now())
				require.NoError(t, err)
				_, err = otherState.ApplyGeneration(t.Context(), pending, time.Now())
				require.NoError(t, err)
				active := client
				active.State = otherState.GenerationStore
				proof, err := active.FetchTrustedSubtree(t.Context(), 2, nil)
				require.NoError(t, err)
				heads, err := otherState.ExportGenerationHeads(t.Context())
				require.NoError(t, err)
				require.Equal(t, head.Heads, heads.Heads)
				forkRoot := merkle.LeafHash([]byte("conflicting private target"))
				fork := signedC2SPTarget(t, trust.CAID, 3, forkRoot, signers...)
				if forkScenario == "private_already_expired" {
					stamp := uint64(time.Now().Unix() - 7200)
					fork = signedAtC2SP(t, stamp, trust.CAID, 3, forkRoot, signers...)
				}
				if optional != nil {
					origin, e := certificate.LogOrigin(trust.CAID, 1)
					require.NoError(t, e)
					sig, e := optional.Sign(origin, uint64(time.Now().Unix()), 0, 3, forkRoot)
					require.NoError(t, e)
					sig.Bytes[0] ^= 1
					line, e := optional.NoteLine(sig)
					require.NoError(t, e)
					fork = append(fork, line...)
					_, _, e = cosign.ParseCheckpointNote(fork, origin, optional.PublicName(), optional.Public())
					require.ErrorIs(t, e, cosign.ErrRejectedVote)
				}
				if forkScenario == "private_age" {
					view, e := otherState.OpenVerifier(t.Context(), 1, nil, time.Now())
					require.NoError(t, e)
					checkVoteBoundaries(t, view, "c2sp-private", trust.CAID, heads.Heads[0].Root, active.Limits, signers...)
					stamp, until := shortObservation(&active.Limits)
					current := signedAtC2SP(t, stamp, trust.CAID, 3, heads.Heads[0].Root, signers...)
					probe.note.Store(&current)
					defer probe.note.Store(nil)
					// The exact checkpoint and subtree are accepted before expiry.
					accepted, e := active.DelayedPrivateForTest(t.Context(), 2, time.Time{})
					require.NoError(t, e)
					require.NotNil(t, accepted)
					reads := probe.data.Load()
					denied, e := active.DelayedPrivateForTest(t.Context(), 2, until)
					require.ErrorIs(t, e, truststate.ErrState)
					require.Nil(t, denied)
					require.Greater(t, probe.data.Load(), reads)
					require.NoError(t, view.Current(t.Context(), time.Now()))
				}
				before, calls := probe.data.Load(), probe.checkpoints.Load()
				if forkScenario == "private_age" {
					stamp, until := shortObservation(&active.Limits)
					fork = signedAtC2SP(t, stamp, trust.CAID, 3, forkRoot, signers...)
					probe.note.Store(&fork)
					_, err = active.DelayedPrivateForTest(t.Context(), 0, until)
				} else {
					probe.note.Store(&fork)
					_, err = active.FetchTrustedSubtree(t.Context(), 0, nil)
				}
				probe.note.Store(nil)
				require.ErrorIs(t, err, truststate.ErrDivergence)
				require.Equal(t, before, probe.data.Load())
				require.Greater(t, probe.checkpoints.Load(), calls)
				require.ErrorIs(t, proof.Current(t.Context(), time.Now()), truststate.ErrDivergence)
				require.NoError(t, otherState.Close())
				reopened, err := truststate.OpenGenerationFilesForUse(t.Context(), config, anchor, policy.Instance, transport.MaxPolicyBytes, time.Second)
				require.NoError(t, err)
				defer func() { require.NoError(t, reopened.Close()) }()
				_, err = reopened.OpenVerifier(t.Context(), 1, nil, time.Now())
				require.ErrorIs(t, err, truststate.ErrDivergence)
			})
		}
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		other := append([]byte(nil), trust.MirrorID...)
		other[len(other)-1]++
		document.PolicyVersion++
		document.Cosigners = append(document.Cosigners, truststate.GenerationCosigner{ID: other, Role: "witness",
			Algorithm: "ML-DSA-44", Public: key.Public().(*mldsa.PublicKey).Bytes(), Required: true})
		document.Cosigners[2].Required = false
		document.Limits.MaxCosignatures = 3
		apply()
		t.Run("private_witness/absent", func(t *testing.T) {
			_, err := client.FetchTrustedSubtree(t.Context(), 2, nil)
			require.NoError(t, err)
		})
		name, err := certificate.Name(other)
		require.NoError(t, err)
		witness, err := cosign.NewSigner(name, key)
		require.NoError(t, err)
		origin, err := certificate.LogOrigin(trust.CAID, 1)
		require.NoError(t, err)
		root := head.Heads[0].Root
		t.Run("private_witness/no_issuer", func(t *testing.T) {
			// The two valid non-issuer votes meet the numeric threshold.
			require.Equal(t, 2, document.MinimumValid)
			require.Len(t, signers, 2)
			missing := signedC2SPTarget(t, trust.CAID, 3, root, signers[1], witness)
			for i, signer := range document.Cosigners[1:] {
				name, err := certificate.Name(signer.ID)
				require.NoError(t, err)
				public := []*mldsa.PublicKey{signers[1].Public(), witness.Public()}[i]
				require.Equal(t, signer.Public, public.Bytes())
				_, _, err = cosign.ParseCheckpointNote(missing, origin, name, public)
				require.NoError(t, err)
			}
			before, calls := probe.data.Load(), probe.checkpoints.Load()
			probe.note.Store(&missing)
			_, err := client.FetchTrustedSubtree(t.Context(), 2, nil)
			probe.note.Store(nil)
			require.ErrorIs(t, err, ErrRemote)
			require.Greater(t, probe.checkpoints.Load(), calls)
			require.Equal(t, before, probe.data.Load())
			// The same structural validation invoked by the durable decoder rejects a weakened issuer binding.
			view, err := state.OpenVerifier(t.Context(), 1, nil, time.Now())
			require.NoError(t, err)
			weak, err := view.CurrentPolicy(t.Context(), time.Now())
			require.NoError(t, err)
			issuer := weak.Cosigners[0]
			weak.Cosigners[0].Required = false
			require.ErrorIs(t, weak.ValidateStructure(), certificate.ErrCertificate)
			replacement, err := mldsa.GenerateKey(mldsa.MLDSA44())
			require.NoError(t, err)
			weak.Cosigners[0] = issuer
			weak.Cosigners[0].Public = replacement.Public().(*mldsa.PublicKey)
			require.ErrorIs(t, weak.ValidateStructure(), certificate.ErrCertificate)
			weak.Cosigners = weak.Cosigners[1:]
			require.ErrorIs(t, weak.ValidateStructure(), certificate.ErrCertificate)
		})
		for _, scenario := range []string{"valid", "invalid", "duplicate", "expired", "future", "three_vote_limit"} {
			t.Run("private_witness/"+scenario, func(t *testing.T) {
				now := time.Now()
				stamp := now
				switch scenario {
				case "expired":
					stamp = now.Add(-client.Limits.MaxCheckpointAge - 2*time.Hour)
				case "future":
					stamp = now.Add(client.Limits.MaxFutureSkew + 2*time.Hour)
				}
				sig, err := witness.Sign(origin, uint64(stamp.Unix()), 0, 3, root)
				require.NoError(t, err)
				if scenario == "invalid" {
					sig.Bytes[0] ^= 1
				}
				line, err := witness.NoteLine(sig)
				require.NoError(t, err)
				note := append(signedC2SPTarget(t, trust.CAID, 3, root, signers...), line...)
				if scenario == "duplicate" {
					note = append(note, line...)
				}
				probe.note.Store(&note)
				defer probe.note.Store(nil)
				before := probe.data.Load()
				if scenario == "three_vote_limit" {
					bounded := client
					bounded.Limits.MaxPolicyBytes = 2*3*len(note) - 1
					_, err = bounded.FetchTrustedSubtree(t.Context(), 2, nil)
					require.ErrorIs(t, err, ErrRemote)
					require.Equal(t, before, probe.data.Load())
					bounded.Limits.MaxPolicyBytes++
					_, err = bounded.FetchTrustedSubtree(t.Context(), 2, nil)
					require.NoError(t, err)
					require.Greater(t, probe.data.Load(), before)
					return
				}
				_, err = client.FetchTrustedSubtree(t.Context(), 2, nil)
				probe.note.Store(nil)
				if scenario != "duplicate" {
					require.NoError(t, err)
					require.Greater(t, probe.data.Load(), before)
				} else {
					require.ErrorIs(t, err, ErrRemote, scenario)
					require.Equal(t, before, probe.data.Load(), scenario)
				}
			})
		}
		document.PolicyVersion++
		document.Cosigners[2].Required = true
		document.MinimumValid = 3
		apply()
		_, err = client.FetchTrustedSubtree(t.Context(), 2, nil)
		require.Error(t, err, "network consumer silently reduced quorum to CA+mirror")
		require.ErrorIs(t, second.Current(t.Context(), time.Now().UTC()), truststate.ErrGenerationChanged)
		document.PolicyVersion++
		document.Continuity = nil
		document.Distribution = "none"
		apply()
		_, err = client.FetchTrustedSubtree(t.Context(), 2, nil)
		require.Error(t, err, "none mode acquired over C2SP")
		require.False(t, errors.Is(err, truststate.ErrGenerationIncomplete), "a mode refusal must not tear trust")
	}
}
