// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

func TestMTCMirrorGenerationInspection(t *testing.T) {
	cfg := mtcFamilyInitConfig(t, "bbolt")
	cfg.MTC.Lifecycle = &config.MTCLifecycleConfig{
		StateStore:     &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "state")},
		AnchorStore:    &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "anchor")},
		MaxPolicyBytes: 1 << 20,
	}
	document := configureGenerationLifecycle(t, cfg)
	role := authorityRoleRecord{AuthorityID: document.Instance.AuthorityID, LogNumber: 1}
	next := copyMTCMirrorConfig(cfg)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	next.MTC.MirrorID = []byte{3}
	next.MTC.MirrorPublic = key.Public().(*mldsa.PublicKey).Bytes()
	require.ErrorContains(t, checkMTCMirrorLifecycle(t.Context(), cfg, next, role), "operational mirror")
	files, err := truststate.OpenGenerationFilesForUpdate(t.Context(), cfg.MTC.Lifecycle.StateStore.DataSource,
		cfg.MTC.Lifecycle.AnchorStore.DataSource, document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	document.PolicyVersion++
	document.Cosigners[1].ID, document.Cosigners[1].Public = next.MTC.MirrorID, next.MTC.MirrorPublic
	wire, err := truststate.EncodeTrustGenerationV1(document, time.Now(), 1<<20)
	require.NoError(t, err)
	prepared, err := files.PrepareLocalGeneration(t.Context(), wire,
		truststate.TrustTransitionApproval{PolicyVersion: document.PolicyVersion, Digest: sha256.Sum256(wire), Validation: document.Validation}, nil, time.Now())
	require.NoError(t, err)
	_, err = files.ApplyGeneration(t.Context(), prepared, time.Now())
	require.NoError(t, err)
	require.NoError(t, files.Close())
	hashes := func() [2][32]byte {
		var result [2][32]byte
		for index, store := range []*db.Config{cfg.MTC.Lifecycle.StateStore, cfg.MTC.Lifecycle.AnchorStore} {
			data, err := os.ReadFile(store.DataSource)
			require.NoError(t, err)
			result[index] = sha256.Sum256(data)
		}
		return result
	}
	before := hashes()
	require.NoError(t, checkMTCMirrorLifecycle(t.Context(), cfg, next, role))
	require.Equal(t, before, hashes(), "mirror preflight must not change either domain")
	require.ErrorContains(t, checkMTCMirrorLifecycle(t.Context(), next, cfg, role), "operational mirror")
	invalid := copyMTCMirrorConfig(next)
	invalid.MTC.Lifecycle.InstancePinDigest = make([]byte, 32)
	require.Error(t, checkMTCMirrorLifecycle(t.Context(), cfg, invalid, role))
	require.Equal(t, before, hashes(), "refusals must not change either domain")
}
