// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// This storage test exercises the atomic publication layer. The real note
// signatures and their receipts are exercised by the public network tests.
func TestLDPSelectionAtomicHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history")
	reopen := func() (*Journal, *LDPStore) {
		j, err := Open(path, "example.test", 1024)
		require.NoError(t, err)
		s, err := OpenLDPStore(j)
		require.NoError(t, err)
		return j, s
	}
	ctx := t.Context()
	now := time.Now().Truncate(time.Second).UTC()
	j, s := reopen()
	defer func() { require.NoError(t, j.Close()) }()
	var token []byte
	var n uint64
	advance := func(size uint64) {
		t.Helper()
		for n < size {
			n++
			var id [32]byte
			binary.BigEndian.PutUint64(id[:], n)
			wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: id[:]})
			require.NoError(t, err)
			_, err = j.Append(id, wire)
			require.NoError(t, err)
		}
		publishUnitHead(t, j)
		if n == 1 {
			_, err := j.AllocateLandmark(now, time.Minute, time.Hour, func([]byte) (int64, error) { return now.Add(2 * time.Hour).Unix(), nil })
			require.NoError(t, err)
		}
		now = now.Add(time.Second)
	}
	selectHead := func() LDPSelection {
		t.Helper()
		state, err := j.Published()
		require.NoError(t, err)
		note := binary.BigEndian.AppendUint64(nil, uint64(now.UnixNano()))
		require.NoError(t, s.SelectLDP(ctx, nil, token, state, note, now, 256))
		current, next, err := s.LDPSelection(ctx)
		require.NoError(t, err)
		require.Equal(t, n, current.State.Size)
		require.Equal(t, note, current.Note)
		token = next
		return current
	}
	for i := uint64(1); i <= 16; i++ {
		advance(i)
		current := selectHead()
		require.Len(t, current.Positions, min(13, int(i)))
		require.Len(t, current.Recent.Cuts, min(6, int(i)+1))
		require.Len(t, current.Extended.Cuts, min(14, int(i)+1))
	}
	before, old, err := s.LDPSelection(ctx)
	require.NoError(t, err)
	now = now.Add(time.Second)
	refreshed := selectHead()
	require.Equal(t, before.Positions, refreshed.Positions)
	require.Equal(t, before.Extended, refreshed.Extended)
	require.NotEqual(t, token, old)
	require.ErrorIs(t, s.CheckLDPSelection(old), ErrConflict)
	advance(512)
	state, err := j.Published()
	require.NoError(t, err)
	require.ErrorIs(t, s.SelectLDP(ctx, nil, old, state, []byte{1}, now, 256), ErrConflict)
	// The aborted CAS must not leak a visible position at the next boundary.
	require.NoError(t, j.read(func(tx database.ReadTransaction) error {
		v, err := journalRecord(tx, metaBucket, noSQLIndexKey('I', 1))
		require.Nil(t, v)
		return err
	}))
	selected := selectHead()
	require.NoError(t, j.Close())
	j, s = reopen()
	restored, restoredToken, err := s.LDPSelection(ctx)
	require.NoError(t, err)
	require.Equal(t, selected, restored)
	require.Equal(t, token, restoredToken)
	for _, size := range []uint64{513, 515, 519, 526} {
		advance(size)
		selected = selectHead()
	}
	require.NoError(t, j.write(func(tx database.WriteTransaction) error { return tx.Del(metaBucket, ldpReceiptKey) }))
	_, _, err = s.LDPSelection(ctx)
	require.ErrorIs(t, err, errLDPReceipt)
	_, _, err = s.PromotionBase(ctx)
	require.ErrorIs(t, err, ErrCorrupt)
	require.NoError(t, j.write(func(tx database.WriteTransaction) error { return tx.Del(metaBucket, ldpSelectionKey) }))
	require.ErrorIs(t, s.SelectLDP(ctx, nil, nil, selected.State, selected.Note, now, 256), errLDPReceipt)
	require.NoError(t, j.write(func(tx database.WriteTransaction) error { return tx.Set(metaBucket, ldpReceiptKey, token) }))
	for _, damage := range [][]byte{nil, {1, 2, 3}} {
		require.NoError(t, j.write(func(tx database.WriteTransaction) error {
			if damage == nil {
				return tx.Del(metaBucket, ldpSelectionKey)
			}
			return tx.Set(metaBucket, ldpSelectionKey, damage)
		}))
		_, _, err = s.LDPSelection(ctx)
		require.ErrorIs(t, err, ErrConflict)
		base, receipt, err := s.PromotionBase(ctx)
		require.NoError(t, err)
		require.True(t, base.Retired)
		require.Equal(t, token, receipt)
		now = now.Add(time.Second)
		recovered := selectHead()
		require.Equal(t, selected.Positions, recovered.Positions)
		require.Equal(t, selected.Extended, recovered.Extended)
	}
	for _, block := range []uint64{0, 1} {
		mask, status, err := s.LDPIndex(block, n, token)
		require.NoError(t, err)
		require.Equal(t, LDPIndexComplete, status)
		if block == 0 {
			require.Equal(t, byte(0xfe), mask[0])
			require.Equal(t, byte(0xff), mask[1])
			require.Equal(t, byte(1), mask[2])
		} else {
			require.Equal(t, byte(0x8b), mask[0])
			require.Zero(t, mask[1])
		}
		for _, compact := range []bool{false, true} {
			cuts, err := merkle.ArchiveCuts(block, n, 0, mask, compact)
			require.NoError(t, err)
			partition, err := s.LDPPartition(ctx, cuts, selected.State)
			require.NoError(t, err)
			for _, h := range cuts[1 : len(cuts)-1] {
				root, err := j.RootAt(h)
				require.NoError(t, err)
				require.NoError(t, partition.Verify(h, root, n, selected.State.Root))
			}
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = s.LDPPartition(canceled, selected.Recent.Cuts, selected.State)
	require.ErrorIs(t, err, context.Canceled)
	require.NoError(t, j.write(func(tx database.WriteTransaction) error {
		return tx.Del(metaBucket, noSQLIndexKey('I', 1))
	}))
	mask, status, err := s.LDPIndex(1, n, token)
	require.NoError(t, err)
	require.Zero(t, status)
	require.Zero(t, mask)
	cuts, err := merkle.ArchiveCuts(1, n, 0, mask, false)
	require.NoError(t, err)
	_, err = s.LDPPartition(ctx, cuts, selected.State)
	require.NoError(t, err)
	now = now.Add(time.Second)
	selectHead()
	mask, status, err = s.LDPIndex(1, n, token)
	require.NoError(t, err)
	require.Equal(t, LDPIndexPartial, status)
	require.Zero(t, mask)
	advance(n + 1)
	selectHead()
	mask, status, err = s.LDPIndex(1, n, token)
	require.NoError(t, err)
	require.Equal(t, LDPIndexPartial, status)
	require.Equal(t, byte(0x40), mask[1])
	require.NoError(t, j.write(func(tx database.WriteTransaction) error { return tx.Set(metaBucket, noSQLIndexKey('I', 1), []byte{1}) }))
	_, _, err = s.LDPIndex(1, n, token)
	require.ErrorIs(t, err, ErrCorrupt)
	for _, bad := range [][]byte{token[:len(token)-1], append(bytes.Clone(token), 0), bytes.Clone(token)} {
		if len(bad) == len(token) {
			bad[len(token)-1] ^= 1
		}
		_, err = s.decodeSelection(bad)
		require.ErrorIs(t, err, ErrCorrupt)
	}
}
