// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

// Called from the real guard/view/journal/mirror/mTLS integration fixture.
// Only the local trust policy changes; all C2SP bytes come from that fixture's
// actual journal and independently signed mirror. No business server is mocked.
func checkGenericMirrorPolicyDistribution(t *testing.T, client DistributionClient, trust certificate.Trust) {
	t.Helper()
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	otherID := bytes.Clone(trust.MirrorID)
	otherID[len(otherID)-1]++
	policy := GenericTrustPolicyV1{
		FormatVersion: 1,
		PolicyVersion: 1,
		AuthorityID:   "test-authority",
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
		Distribution:  "c2sp-private",
		CAID:          trust.CAID,
		LogNumber:     trust.LogNumber,
		Mode:          trust.Mode,
		CAPublic:      trust.CAPublic.Bytes(),
		Cosigners: []GenericPolicyCosigner{
			{ID: trust.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: trust.CAPublic.Bytes(), Required: true},
			{ID: trust.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: trust.MirrorPublic.Bytes()},
			{ID: otherID, Role: "mirror", Algorithm: "ML-DSA-44", Public: otherKey.Public().(*mldsa.PublicKey).Bytes()},
		},
		MinimumValid: 2,
		Revocation:   "not-required",
		Purpose:      trust.Purpose,
		DNSName:      trust.DNSName,
		Limits:       trust.Limits,
	}
	// Three explicitly trusted identities, while each accepted checkpoint
	// still needs only the CA and one selected mirror.
	policy.Limits.MaxCosignatures = len(policy.Cosigners)
	initial, identity, err := EncodeGenericTrustPolicyV1(policy, time.Now(), client.MaxPolicyBytes)
	require.NoError(t, err)
	dir := t.TempDir()
	state, err := truststate.Open(filepath.Join(dir, "policy"), filepath.Join(dir, "anchor"), identity, client.MaxPolicyBytes)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, state.Close()) })
	require.NoError(t, state.Bootstrap(1, sha256.Sum256(initial), initial,
		ValidateGenericTrustPolicyForIdentity(identity, 1, client.MaxPolicyBytes)))
	client.State = state
	first, err := client.FetchTrustedSubtreeWithPolicy(t.Context(), 0, trust.MirrorID)
	require.NoError(t, err)
	_, _, err = first.Landmark()
	require.NoError(t, err)
	head, found, err := state.Checkpoint()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, uint64(1), head.Size)

	for _, id := range [][]byte{nil, trust.CAID, []byte{9, 8, 7}, otherID} {
		_, err := client.FetchTrustedSubtreeWithPolicy(t.Context(), 0, id)
		require.Error(t, err, "untrusted ID, CA-as-mirror or absent mirror signature must be refused")
	}
	apply := func(next GenericTrustPolicyV1) {
		t.Helper()
		wire, nextIdentity, err := EncodeGenericTrustPolicyV1(next, time.Now(), client.MaxPolicyBytes)
		require.NoError(t, err)
		require.Equal(t, identity, nextIdentity, "mirror policy must not replace the CA/log identity")
		require.NoError(t, state.ApplyAuthenticated(next.PolicyVersion, wire,
			ValidateGenericTrustPolicyForIdentity(identity, next.PolicyVersion, client.MaxPolicyBytes)))
	}

	withdrawn := policy
	withdrawn.PolicyVersion = 2
	withdrawn.Cosigners = []GenericPolicyCosigner{policy.Cosigners[0], policy.Cosigners[2]}
	apply(withdrawn)
	_, _, err = first.Landmark()
	require.Error(t, err, "a handle obtained before a trust update must not remain usable")
	_, err = client.FetchTrustedSubtreeWithPolicy(t.Context(), 0, trust.MirrorID)
	require.Error(t, err, "an explicitly withdrawn mirror must not be selected")
	actual, found, err := state.Checkpoint()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, head, actual)
	require.ErrorIs(t, state.ApplyAuthenticated(1, initial,
		ValidateGenericTrustPolicyForIdentity(identity, 1, client.MaxPolicyBytes)), truststate.ErrRollback)

	policy.PolicyVersion = 3
	apply(policy)
	_, err = client.FetchTrustedSubtreeWithPolicy(t.Context(), 0, trust.MirrorID)
	require.NoError(t, err)
	for _, change := range []struct {
		name string
		edit func(*GenericTrustPolicyV1)
	}{
		{name: "no distribution permission", edit: func(p *GenericTrustPolicyV1) { p.Distribution = "none" }},
		{name: "higher quorum", edit: func(p *GenericTrustPolicyV1) { p.MinimumValid = 3 }},
		{name: "additional required signer", edit: func(p *GenericTrustPolicyV1) { p.Cosigners[2].Required = true }},
	} {
		t.Run(change.name, func(t *testing.T) {
			policy.PolicyVersion++
			changed := policy
			changed.Cosigners = append([]GenericPolicyCosigner(nil), policy.Cosigners...)
			change.edit(&changed)
			apply(changed)
			_, err := client.FetchTrustedSubtreeWithPolicy(t.Context(), 0, trust.MirrorID)
			require.Error(t, err)
			actual, _, err := state.Checkpoint()
			require.NoError(t, err)
			require.Equal(t, head, actual)
		})
	}
}
