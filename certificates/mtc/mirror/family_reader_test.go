// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMirrorFamilyPublicAddress(t *testing.T) {
	x := newFamilyFixture(t)
	firstHash := sha256.Sum256([]byte(x.family.origin(1)))
	secondHash := sha256.Sum256([]byte(x.family.origin(2)))
	_, err := x.family.ReaderByOriginHash(secondHash)
	require.Error(t, err, "future public address must not create a log")
	_, err = x.family.Reader(2)
	require.Error(t, err)
	for _, number := range []uint16{0, 4, 65535} {
		_, err := x.family.Reader(number)
		require.Error(t, err)
	}
	_, err = x.family.ReaderByOriginHash([32]byte{})
	require.Error(t, err)
	first, err := x.family.Log(1)
	require.NoError(t, err)
	c1, records1, ca1 := x.request(t, 1, "first")
	_, err = first.Apply(c1, records1, nil, ca1)
	require.NoError(t, err)
	reader, err := x.family.ReaderByOriginHash(firstHash)
	require.NoError(t, err)
	require.Nil(t, reader.replica.signer)
	original, err := reader.CheckpointNote()
	require.NoError(t, err)
	second, err := x.family.Log(2)
	require.NoError(t, err)
	c2, records2, ca2 := x.request(t, 2, "second")
	_, err = second.Apply(c2, records2, nil, ca2)
	require.NoError(t, err)
	x.close(t)
	x.reopen(t)
	// Public reads are independent of a mutation waiting on the signer.
	x.family.mu.Lock()
	t.Cleanup(x.family.mu.Unlock)
	for _, item := range []struct {
		hash [32]byte
		root [32]byte
		wire []byte
	}{{firstHash, c1.Root, records1[0].Wire}, {secondHash, c2.Root, records2[0].Wire}} {
		reader, err := x.family.ReaderByOriginHash(item.hash)
		require.NoError(t, err)
		state, err := reader.State()
		require.NoError(t, err)
		require.Equal(t, item.hash, sha256.Sum256([]byte(state.Origin)))
		tile, err := reader.Tile(0, 0, 1)
		require.NoError(t, err)
		require.Equal(t, item.root[:], tile)
		bundle, err := reader.EntryBundleLimited(0, 1, 65535)
		require.NoError(t, err)
		expected := binary.BigEndian.AppendUint16(nil, uint16(len(item.wire)))
		require.Equal(t, append(expected, item.wire...), bundle)
		_, err = reader.Tile(0, 0, 2)
		require.Error(t, err)
		_, err = reader.EntryBundleLimited(0, 1, len(item.wire))
		require.Error(t, err)
	}
	reader, err = x.family.ReaderByOriginHash(firstHash)
	require.NoError(t, err)
	note, err := reader.CheckpointNote()
	require.NoError(t, err)
	require.Equal(t, original, note)
	// A corrupt address cannot redirect a request to another valid log.
	require.NoError(t, x.family.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		return tx.Set(mirrorFamilyTable, firstHash[:], []byte{0, 2})
	}))
	_, err = x.family.ReaderByOriginHash(firstHash)
	require.Error(t, err)
	_, err = x.family.ReaderByOriginHash(secondHash)
	require.NoError(t, err, "a corrupt historical address must not redirect or hide another log")
}

func TestMirrorFamilyReaderEmpty(t *testing.T) {
	var family *Family
	_, err := family.Reader(1)
	require.Error(t, err)
	_, err = family.ReaderByOriginHash([32]byte{})
	require.Error(t, err)
	for _, reader := range []*FamilyReader{nil, {}} {
		origin, name, key := reader.Identity()
		require.Empty(t, origin)
		require.Empty(t, name)
		require.Nil(t, key)
		name, key = reader.MirrorIdentity()
		require.Empty(t, name)
		require.Nil(t, key)
		_, err := reader.State()
		require.Error(t, err)
		_, err = reader.CheckpointNote()
		require.Error(t, err)
		_, err = reader.Tile(0, 0, 1)
		require.Error(t, err)
		_, err = reader.EntryBundleLimited(0, 1, 1024)
		require.Error(t, err)
	}
}
