// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package mirror

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func familyFiles(t *testing.T, x *familyFixture) [2][32]byte {
	t.Helper()
	var sums [2][32]byte
	for index, path := range []string{x.logPath, x.statePath} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		sums[index] = sha256.Sum256(data)
	}
	return sums
}

func readChangedFamily(t *testing.T, x *familyFixture, signer *cosign.Signer, number uint16) []byte {
	t.Helper()
	before := familyFiles(t, x)
	note, err := ReadPreparedFamilyCheckpoint(context.Background(), x.logPath, x.statePath,
		x.origin, x.ca.PublicName(), signer.PublicName(), x.ca.Public(), signer.Public(), 3, 1, 1, number)
	require.NoError(t, err)
	require.Equal(t, before, familyFiles(t, x), "observation must not mutate either store")
	return note
}

func TestMirrorFamilySignerChange(t *testing.T) {
	x := newFamilyFixture(t)
	ctx := context.Background()
	first := applyFamilyPublicLog(t, x, 1)
	head, err := first.State()
	require.NoError(t, err)
	ca, err := x.ca.Sign(head.Origin, uint64(time.Now().Unix()), 0, head.Size, head.Root)
	require.NoError(t, err)
	_, err = first.RefreshLocalCheckpoint(ctx, head, ca)
	require.NoError(t, err)
	require.NoError(t, x.family.PromotePublic(ctx, time.Hour))
	firstReader, err := x.family.Reader(1)
	require.NoError(t, err)
	firstPublic, found, err := firstReader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, firstPublic.Refreshed)
	firstNote, err := first.CheckpointNote()
	require.NoError(t, err)
	second := applyFamilyPublicLog(t, x, 2)
	require.NoError(t, x.family.PromotePublic(ctx, time.Hour))
	secondHead, err := second.State()
	require.NoError(t, err)
	secondNote, err := second.CheckpointNote()
	require.NoError(t, err)
	secondReader, err := x.family.Reader(2)
	require.NoError(t, err)
	_, found, err = secondReader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	old := x.signer
	next := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.3")
	x.close(t)
	_, err = OpenFamily(x.logPath, x.statePath, x.origin, x.ca.PublicName(), x.ca.Public(), next, 3, 1, 1)
	require.Error(t, err, "opening with another key cannot rotate it")
	changed, signature, err := ReplaceFamilySigner(ctx, x.logPath, x.statePath,
		x.origin, x.ca.PublicName(), x.ca.Public(), next, 3, 1, 1, 2, old.PublicName(), old.Public())
	require.NoError(t, err)
	require.Equal(t, secondHead, changed)
	require.NoError(t, cosign.Verify(next.Public(), signature, changed.Origin, 0, changed.Size, changed.Root))
	note := readChangedFamily(t, x, next, 2)
	require.NotEqual(t, secondNote, note)
	verified, _, err := cosign.ParseCheckpointNote(note, changed.Origin, next.PublicName(), next.Public())
	require.NoError(t, err)
	require.Equal(t, changed, verified)
	_, _, err = cosign.ParseCheckpointNote(note, changed.Origin, old.PublicName(), old.Public())
	require.Error(t, err)
	_, err = OpenFamily(x.logPath, x.statePath, x.origin, x.ca.PublicName(), x.ca.Public(), old, 3, 1, 1)
	require.Error(t, err)
	_, _, err = ReplaceFamilySigner(ctx, x.logPath, x.statePath, x.origin,
		x.ca.PublicName(), x.ca.Public(), next, 3, 1, 1, 2, old.PublicName(), old.Public())
	require.Error(t, err, "a lost result is observed, not replayed")
	x.signer = next
	x.reopen(t)
	first, err = x.family.Log(1)
	require.NoError(t, err)
	again, err := first.CheckpointNote()
	require.NoError(t, err)
	require.Equal(t, firstNote, again)
	firstReader, err = x.family.Reader(1)
	require.NoError(t, err)
	preserved, found, err := firstReader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, firstPublic, preserved, "refreshed historical evidence survives closure and rotation")
	_, _, err = cosign.ParseCheckpointNote(preserved.Note, head.Origin, old.PublicName(), old.Public())
	require.NoError(t, err)
	_, sig, found, err := first.LatestSignature()
	require.NoError(t, err)
	require.True(t, found)
	_, err = first.SignSubtree(head, sig, 0, head.Size, head.Root, nil)
	require.Error(t, err, "the old private signer is no longer available")
	secondReader, err = x.family.Reader(2)
	require.NoError(t, err)
	_, found, err = secondReader.PublicPrefix()
	require.NoError(t, err)
	require.False(t, found, "the old current promotion cannot be trusted under the new identity")
	require.NoError(t, x.family.PromotePublic(ctx, time.Hour))
	promoted, found, err := secondReader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, note, promoted.Note)
	applyFamilyPublicLog(t, x, 3)
	require.NoError(t, x.family.PromotePublic(ctx, time.Hour))
	thirdReader, err := x.family.Reader(3)
	require.NoError(t, err)
	third, found, err := thirdReader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	_, _, err = cosign.ParseCheckpointNote(third.Note, third.State.Origin, next.PublicName(), next.Public())
	require.NoError(t, err)
	x.close(t)
	// The binding is shared by all logs, not forgotten when its log closes.
	rebound := changeTestSigner(t, old.PublicName())
	before := familyFiles(t, x)
	_, _, err = ReplaceFamilySigner(ctx, x.logPath, x.statePath, x.origin,
		x.ca.PublicName(), x.ca.Public(), rebound, 3, 1, 1, 3, next.PublicName(), next.Public())
	require.Error(t, err)
	require.Equal(t, before, familyFiles(t, x))
}

func TestMirrorFamilySignerChangeRefusals(t *testing.T) {
	for _, scenario := range []string{"stale-current", "foreign-key", "pending", "corrupt-note", "corrupt-promotion", "canceled", "missing", "old-layout"} {
		t.Run(scenario, func(t *testing.T) {
			x := newFamilyFixture(t)
			applyFamilyPublicLog(t, x, 1)
			require.NoError(t, x.family.PromotePublic(context.Background(), time.Hour))
			next := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.3")
			if scenario == "pending" || scenario == "corrupt-note" || scenario == "corrupt-promotion" {
				require.NoError(t, x.family.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
					return x.family.scope(x.family.state, tx, tx, 1, mirrorFamilyTables(), func(_ database.ReadTransaction, write database.WriteTransaction) error {
						key := pendingKey
						if scenario == "corrupt-note" {
							key = mirrorSignatureKey
						}
						if scenario == "corrupt-promotion" {
							key = familyPublicPrefixKey
						}
						return write.Set(metaBucket, key, []byte("invalid"))
					})
				}))
			}
			if scenario == "old-layout" {
				require.NoError(t, x.family.logs.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
					return tx.Set(mirrorFamilyTable, familyIdentityKey, make([]byte, 32))
				}))
			}
			x.close(t)
			before := familyFiles(t, x)
			ctx := context.Background()
			if scenario == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			number := uint16(1)
			if scenario == "stale-current" {
				number = 2
			}
			previous := x.signer
			if scenario == "foreign-key" {
				previous = changeTestSigner(t, previous.PublicName())
			}
			logPath := x.logPath
			if scenario == "missing" {
				logPath = filepath.Join(filepath.Dir(logPath), "missing.db")
			}
			_, _, err := ReplaceFamilySigner(ctx, logPath, x.statePath, x.origin,
				x.ca.PublicName(), x.ca.Public(), next, 3, 1, 1, number, previous.PublicName(), previous.Public())
			require.Error(t, err)
			require.Equal(t, before, familyFiles(t, x), "refusal must not repair or rotate existing state")
			if scenario == "missing" {
				_, err := os.Stat(logPath)
				require.True(t, os.IsNotExist(err))
			}
			_, err = ReadPreparedFamilyCheckpoint(ctx, logPath, x.statePath, x.origin,
				x.ca.PublicName(), next.PublicName(), x.ca.Public(), next.Public(), 3, 1, 1, number)
			require.Error(t, err)
			require.Equal(t, before, familyFiles(t, x))
		})
	}
}

func TestMirrorFamilyEmptySignerChange(t *testing.T) {
	x := newFamilyFixture(t)
	x.close(t)
	next := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.3")
	before := familyFiles(t, x)
	_, err := ReadPreparedFamilyCheckpoint(context.Background(), x.logPath, x.statePath, x.origin,
		x.ca.PublicName(), x.signer.PublicName(), x.ca.Public(), x.signer.Public(), 3, 1, 1, 1)
	require.Error(t, err, "initial identity is not a completed replacement")
	require.Equal(t, before, familyFiles(t, x))
	head, sig, err := ReplaceFamilySigner(context.Background(), x.logPath, x.statePath, x.origin,
		x.ca.PublicName(), x.ca.Public(), next, 3, 1, 1, 1, x.signer.PublicName(), x.signer.Public())
	require.NoError(t, err)
	require.Zero(t, head.Size)
	require.Empty(t, sig.Bytes)
	require.Empty(t, readChangedFamily(t, x, next, 1))
	x.signer = next
	x.reopen(t)
	log := applyFamilyPublicLog(t, x, 1)
	note, err := log.CheckpointNote()
	require.NoError(t, err)
	_, _, err = cosign.ParseCheckpointNote(note, head.Origin, next.PublicName(), next.Public())
	require.NoError(t, err)
}
