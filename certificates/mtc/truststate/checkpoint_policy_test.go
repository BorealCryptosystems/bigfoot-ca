// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func TestCheckpointPolicyComparison(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "policy"), filepath.Join(dir, "anchor"), "ca/log", 1024)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	firstPolicy := []byte("policy:first")
	firstDigest := sha256.Sum256(firstPolicy)
	require.NoError(t, store.Bootstrap(1, firstDigest, firstPolicy, validatePolicy))
	first := Checkpoint{Size: 1, Root: merkle.LeafHash([]byte("one"))}
	require.NoError(t, store.AdvanceCheckpointForPolicy(1, firstDigest, first, nil))
	tree, err := merkle.NewTree([][]byte{[]byte("one"), []byte("two")}, 2)
	require.NoError(t, err)
	proof, err := tree.ConsistencyProof(0, 1, 2)
	require.NoError(t, err)
	next := Checkpoint{Size: 2, Root: tree.Root()}
	nextPolicy := []byte("policy:next")
	nextDigest := sha256.Sum256(nextPolicy)
	require.NoError(t, store.ApplyAuthenticated(2, nextPolicy, validatePolicy))
	for _, invalid := range []struct {
		name    string
		version uint64
		digest  [32]byte
	}{
		{name: "policy changed after verification", version: 1, digest: firstDigest},
		{name: "wrong digest", version: 2, digest: firstDigest},
		{name: "missing version", version: 0, digest: nextDigest},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			require.ErrorIs(t, store.AdvanceCheckpointForPolicy(invalid.version, invalid.digest, next, proof), ErrState)
			actual, found, err := store.Checkpoint()
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, first, actual, "a refused policy must not advance either domain")
		})
	}
	require.NoError(t, store.AdvanceCheckpointForPolicy(2, nextDigest, next, proof))
	actual, found, err := store.Checkpoint()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, next, actual)
	require.ErrorIs(t, store.ApplyAuthenticated(1, firstPolicy, validatePolicy), ErrRollback)
}
