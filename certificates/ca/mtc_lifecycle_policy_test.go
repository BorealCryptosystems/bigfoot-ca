// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func lifecycleGenericPolicy(authority string, trust certificate.Trust) transport.GenericTrustPolicyV1 {
	return transport.GenericTrustPolicyV1{
		FormatVersion: 1,
		PolicyVersion: 1,
		AuthorityID:   authority,
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
		Distribution:  "c2sp-private",
		CAID:          trust.CAID,
		LogNumber:     trust.LogNumber,
		Mode:          trust.Mode,
		CAPublic:      trust.CAPublic.Bytes(),
		Cosigners: []transport.GenericPolicyCosigner{
			{ID: trust.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: trust.CAPublic.Bytes(), Required: true},
			{ID: trust.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: trust.MirrorPublic.Bytes()},
		},
		MinimumValid: 2,
		Revocation:   "not-required",
		Purpose:      trust.Purpose,
		DNSName:      trust.DNSName,
		Limits:       trust.Limits,
	}
}

func TestMTCGenericLifecycleConfiguration(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
		caKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.CAPublic)
		require.NoError(t, err)
		mirrorKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.MirrorPublic)
		require.NoError(t, err)
		trust := certificate.Trust{
			Mode:         certificate.TrustDirectKey,
			CAID:         cfg.MTC.CAID,
			LogNumber:    cfg.MTC.LogNumber,
			CAPublic:     caKey,
			MirrorID:     cfg.MTC.MirrorID,
			MirrorPublic: mirrorKey,
			Revocation:   certificate.RevocationByPolicyNotRequired,
			Limits:       certificate.DefaultLimits(),
		}
		policy := lifecycleGenericPolicy(cfg.AuthorityConfig.AuthorityID, trust)
		data, _, err := transport.EncodeGenericTrustPolicyV1(policy, time.Now(), cfg.MTC.Lifecycle.MaxPolicyBytes)
		require.NoError(t, err)
		cfg.MTC.Lifecycle.PolicyFile = filepath.Join(t.TempDir(), "policy.json")
		require.NoError(t, os.WriteFile(cfg.MTC.Lifecycle.PolicyFile, data, 0600))
		digest := sha256.Sum256(data)
		cfg.MTC.Lifecycle.PolicyDigest = digest[:]
		cfg.MTC.TransportTimeout = &provisioner.Duration{Duration: 300 * time.Second}
		cfg.CRL = &config.CRLConfig{
			Enabled:       true,
			CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
		}
	}, nil)
}

func TestMTCGenericLifecyclePolicyVersion(t *testing.T) {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	current := certificate.Trust{
		Mode:         certificate.TrustDirectKey,
		CAID:         []byte{1},
		LogNumber:    1,
		CAPublic:     caKey.Public().(*mldsa.PublicKey),
		MirrorID:     []byte{2},
		MirrorPublic: mirrorKey.Public().(*mldsa.PublicKey),
		Revocation:   certificate.RevocationByPolicyNotRequired,
		Limits:       certificate.DefaultLimits(),
	}
	dir := t.TempDir()
	options := mtcLifecycleOptions{
		statePath:   filepath.Join(dir, "state"),
		anchorPath:  filepath.Join(dir, "anchor"),
		authorityID: uuid.NewString(),
		client:      transport.DistributionClient{MaxPolicyBytes: 64 << 10},
	}
	first := lifecycleGenericPolicy(options.authorityID, current)
	selectPolicy := func(policy transport.GenericTrustPolicyV1) mtcLifecycleOptions {
		t.Helper()
		selected := options
		payload, err := json.Marshal(policy)
		require.NoError(t, err)
		selected.trustSource = mtcLifecycleFilePolicy{payload: payload, digest: sha256.Sum256(payload)}
		return selected
	}
	options = selectPolicy(first)
	validator, state, err := openMTCGenericLifecycleValidator(current, options)
	require.NoError(t, err)
	identity := state.Identity()
	_, err = validator.VerifyPrevious(t.Context(), []byte("malformed certificate"))
	require.Error(t, err)
	head := truststate.Checkpoint{Size: 1, Root: merkle.LeafHash([]byte("retained checkpoint"))}
	require.NoError(t, state.AdvanceCheckpointForPolicy(1, options.trustSource.(mtcLifecycleFilePolicy).digest, head, nil))
	require.NoError(t, state.Close())

	for _, change := range []struct {
		name string
		edit func(*transport.GenericTrustPolicyV1)
	}{
		{name: "foreign authority", edit: func(p *transport.GenericTrustPolicyV1) { p.AuthorityID = uuid.NewString() }},
		{name: "foreign log", edit: func(p *transport.GenericTrustPolicyV1) { p.LogNumber++ }},
		{name: "active mirror not trusted", edit: func(p *transport.GenericTrustPolicyV1) { p.Cosigners[1].ID = []byte{3} }},
		{name: "expired policy", edit: func(p *transport.GenericTrustPolicyV1) { p.ExpiresAt = time.Now().Add(-time.Minute).Unix() }},
		{name: "same version substitution", edit: func(p *transport.GenericTrustPolicyV1) { p.DNSName = "other.example" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			invalid := first
			invalid.Cosigners = append([]transport.GenericPolicyCosigner(nil), first.Cosigners...)
			change.edit(&invalid)
			_, opened, err := openMTCGenericLifecycleValidator(current, selectPolicy(invalid))
			require.Error(t, err)
			require.Nil(t, opened)
		})
	}
	_, state, err = openMTCGenericLifecycleValidator(current, options)
	require.NoError(t, err, "refusals must not change or lock the previous policy")
	require.NoError(t, state.Close())

	nextKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	next := first
	next.PolicyVersion = 2
	next.Cosigners = append([]transport.GenericPolicyCosigner(nil), first.Cosigners...)
	next.Cosigners[1].ID = []byte{3}
	next.Cosigners[1].Public = nextKey.Public().(*mldsa.PublicKey).Bytes()
	nextCurrent := current
	nextCurrent.MirrorID = next.Cosigners[1].ID
	nextCurrent.MirrorPublic = nextKey.Public().(*mldsa.PublicKey)
	_, state, err = openMTCGenericLifecycleValidator(nextCurrent, selectPolicy(next))
	require.NoError(t, err)
	require.Equal(t, identity, state.Identity())
	retained, found, err := state.Checkpoint()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, head, retained)
	require.NoError(t, state.Close())
	_, state, err = openMTCGenericLifecycleValidator(current, options)
	require.ErrorIs(t, err, truststate.ErrRollback)
	require.Nil(t, state)
}
