// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func applyFamilyPublicLog(t *testing.T, x *familyFixture, number uint16) *FamilyLog {
	t.Helper()
	log, err := x.family.Log(number)
	require.NoError(t, err)
	candidate, entries, ca := x.request(t, number, "published entry")
	_, err = log.Apply(candidate, entries, nil, ca)
	require.NoError(t, err)
	return log
}

func TestMirrorFamilyPublicPromotion(t *testing.T) {
	x := newFamilyFixture(t)
	ctx := context.Background()
	reader, err := x.family.Reader(1)
	require.NoError(t, err)
	_, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.False(t, found)
	require.Error(t, x.family.PromotePublic(ctx, time.Hour), "empty log is not a publication")
	applyFamilyPublicLog(t, x, 1)
	applyFamilyPublicLog(t, x, 2)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, x.family.PromotePublic(canceled, time.Hour), context.Canceled)
	_, found, err = reader.PublicPrefix()
	require.NoError(t, err)
	require.False(t, found)
	require.NoError(t, x.family.PromotePublic(ctx, time.Hour))
	through, err := x.family.publishedThrough(ctx, 2)
	require.NoError(t, err)
	require.Equal(t, uint16(1), through)
	first, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, uint64(1), first.State.Size)
	x.close(t)
	x.reopen(t)
	reader, err = x.family.Reader(1)
	require.NoError(t, err)
	// Neither reader needs the publisher or signing mutex after restart.
	x.family.mu.Lock()
	x.family.publicMu.Lock()
	again, found, err := reader.PublicPrefix()
	x.family.publicMu.Unlock()
	x.family.mu.Unlock()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, first, again)
	applyFamilyPublicLog(t, x, 3)
	require.NoError(t, x.family.PromotePublic(ctx, time.Hour))
	again, found, err = reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, first, again, "closed publications are not re-timestamped")
	through, err = x.family.publishedThrough(ctx, 3)
	require.NoError(t, err)
	require.Equal(t, uint16(2), through)
	var absent *FamilyReader
	_, _, err = absent.PublicPrefix()
	require.Error(t, err)
	require.Error(t, x.family.PromotePublic(nil, time.Hour))
	require.Error(t, x.family.PromotePublic(ctx, 0))
}

func TestMirrorFamilyPublicRefreshRestart(t *testing.T) {
	x := newFamilyFixture(t)
	log := applyFamilyPublicLog(t, x, 1)
	state, err := log.State()
	require.NoError(t, err)
	ca, err := x.ca.Sign(state.Origin, uint64(time.Now().Unix()), 0, state.Size, state.Root)
	require.NoError(t, err)
	_, err = log.RefreshLocalCheckpoint(context.Background(), state, ca)
	require.NoError(t, err)
	require.NoError(t, x.family.PromotePublic(context.Background(), time.Hour))
	reader, err := x.family.Reader(1)
	require.NoError(t, err)
	prefix, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, prefix.Refreshed)
	original, err := log.CheckpointNote()
	require.NoError(t, err)
	require.NotEqual(t, original, prefix.Note)
	x.close(t)
	x.reopen(t)
	require.NoError(t, x.family.PromotePublic(context.Background(), time.Hour))
	reader, err = x.family.Reader(1)
	require.NoError(t, err)
	again, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, prefix, again, "restart cannot replace the timed pair with its original note")
}

func TestMirrorFamilyPublicCurrentFailure(t *testing.T) {
	x := newFamilyFixture(t)
	applyFamilyPublicLog(t, x, 1)
	applyFamilyPublicLog(t, x, 2)
	// Real durable corruption in the current receipt must not prevent the
	// separate, valid closed prefix from being promoted and read.
	require.NoError(t, x.family.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		return x.family.scope(x.family.state, tx, tx, 2, mirrorFamilyTables(), func(_ database.ReadTransaction, write database.WriteTransaction) error {
			return write.Set(metaBucket, caSignatureKey, []byte("invalid receipt"))
		})
	}))
	err := x.family.PromotePublic(context.Background(), time.Hour)
	require.ErrorIs(t, err, ErrReplica)
	require.Contains(t, err.Error(), "current mirror log 2")
	reader, err := x.family.Reader(1)
	require.NoError(t, err)
	_, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
}

func TestMirrorFamilyPublicConcurrent(t *testing.T) {
	x := newFamilyFixture(t)
	applyFamilyPublicLog(t, x, 1)
	applyFamilyPublicLog(t, x, 2)
	require.NoError(t, x.family.PromotePublic(context.Background(), time.Hour))
	reader, err := x.family.Reader(1)
	require.NoError(t, err)
	original, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	var done sync.WaitGroup
	errors := make(chan error, 8)
	for range 8 {
		done.Go(func() {
			for range 4 {
				if err := x.family.PromotePublic(context.Background(), time.Hour); err != nil {
					errors <- err
					return
				}
				prefix, found, err := reader.PublicPrefix()
				if err != nil || !found || prefix.State != original.State || string(prefix.Note) != string(original.Note) {
					errors <- ErrReplica
					return
				}
			}
		})
	}
	done.Wait()
	close(errors)
	for err := range errors {
		require.NoError(t, err)
	}
}

func TestMirrorFamilyPublicCorruption(t *testing.T) {
	x := newFamilyFixture(t)
	applyFamilyPublicLog(t, x, 1)
	require.NoError(t, x.family.PromotePublic(context.Background(), time.Hour))
	reader, err := x.family.Reader(1)
	require.NoError(t, err)
	prefix, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	encoded, err := encodePublicPrefix(prefix.Note, false, prefix.PromotedAt)
	require.NoError(t, err)
	for _, damaged := range [][]byte{
		nil,
		{1},
		append([]byte{2}, encoded[1:]...),
		append([]byte{1, 2}, encoded[2:]...),
		append(make([]byte, familyPublicHeaderSize), prefix.Note...),
		append(append([]byte(nil), encoded[:familyPublicHeaderSize]...), []byte("not a note")...),
	} {
		_, err := reader.decodePublicPrefix(damaged)
		require.Error(t, err)
	}
	future := append([]byte(nil), encoded...)
	binary.BigEndian.PutUint64(future[2:], uint64(time.Now().Add(time.Hour).UnixNano()))
	require.NoError(t, x.family.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		return x.family.scope(x.family.state, tx, tx, 1, mirrorFamilyTables(), func(_ database.ReadTransaction, write database.WriteTransaction) error {
			return write.Set(metaBucket, familyPublicPrefixKey, future)
		})
	}))
	require.Error(t, x.family.PromotePublic(context.Background(), time.Hour), "clock regression must preserve the previous publication")
	again, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, again.PromotedAt.After(time.Now()))
}

func TestMirrorStoredDuplicateAfterRestart(t *testing.T) {
	for _, role := range []string{"issuer", "mirror"} {
		t.Run(role, func(t *testing.T) {
			x := newFamilyFixture(t)
			applyFamilyPublicLog(t, x, 1)
			require.NoError(t, x.family.PromotePublic(t.Context(), time.Hour))
			reader, err := x.family.Reader(1)
			require.NoError(t, err)
			prefix, found, err := reader.PublicPrefix()
			require.NoError(t, err)
			require.True(t, found)

			// Duplicate one genuine signature without changing the other vote,
			// the checkpoint body or the publication timestamp.
			name := x.ca.PublicName()
			if role == "mirror" {
				name = x.signer.PublicName()
			}
			_, votes, ok := bytes.Cut(prefix.Note, []byte("\n\n"))
			require.True(t, ok)
			var duplicate []byte
			for line := range bytes.SplitAfterSeq(votes, []byte("\n")) {
				if bytes.HasPrefix(line, []byte("— "+name+" ")) {
					require.Nil(t, duplicate)
					duplicate = line
				}
			}
			require.NotEmpty(t, duplicate)
			note := append(bytes.Clone(prefix.Note), duplicate...)
			damaged, err := encodePublicPrefix(note, prefix.Refreshed, prefix.PromotedAt)
			require.NoError(t, err)
			require.NoError(t, x.family.state.Modify(t.Context(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
				return x.family.scope(x.family.state, tx, tx, 1, mirrorFamilyTables(), func(_ database.ReadTransaction, write database.WriteTransaction) error {
					return write.Set(metaBucket, familyPublicPrefixKey, damaged)
				})
			}))

			x.close(t)
			x.reopen(t)
			reader, err = x.family.Reader(1)
			require.NoError(t, err)
			got, found, err := reader.PublicPrefix()
			require.ErrorIs(t, err, ErrReplica)
			require.ErrorIs(t, err, cosign.ErrInvalid)
			require.False(t, found)
			require.Zero(t, got)
			original, err := reader.CheckpointNote()
			require.NoError(t, err)
			require.Equal(t, prefix.Note, original)
		})
	}
}
