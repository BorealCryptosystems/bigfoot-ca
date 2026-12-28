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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func changeTestSigner(t *testing.T, name string) *cosign.Signer {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	signer, err := cosign.NewSigner(name, key)
	require.NoError(t, err)
	return signer
}

func TestReplicaSignerChangePreservesJournal(t *testing.T) {
	for _, mode := range []struct {
		name   string
		fenced bool
		empty  bool
	}{
		{name: "local"},
		{name: "fenced", fenced: true},
		{name: "empty local", empty: true},
		{name: "empty fenced", fenced: true, empty: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath, statePath := filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db")
			origin := "oid/1.3.6.1.4.1.32473.1.0.0"
			ca := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.1")
			old := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.2")
			next := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.3")
			r, err := Open(logPath, statePath, origin, ca.PublicName(), ca.Public(), old, 8, 8)
			require.NoError(t, err)
			t.Cleanup(func() {
				if r != nil {
					require.NoError(t, r.Close())
				}
			})
			if mode.fenced {
				require.NoError(t, r.EnableFencedProtocol())
			}
			identity, err := r.log.Identity()
			require.NoError(t, err)
			var originalNote, originalReceipt []byte
			claim := effect.Claim{Generation: 1, ID: [32]byte{1}, Kind: ApplyEffectKind}
			if !mode.empty {
				entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("retained public entry")})
				require.NoError(t, err)
				head := checkpoint.Candidate{
					State:        checkpoint.State{Origin: origin, Size: 1, Root: merkle.LeafHash(entry)},
					PreviousRoot: merkle.EmptyHash(),
				}
				sig, err := ca.Sign(origin, 42, 0, 1, head.Root)
				require.NoError(t, err)
				records := []ledger.Record{{RequestID: [32]byte{1}, Wire: entry}}
				if mode.fenced {
					claim.Digest, err = ApplyDigest(head, records, nil, sig)
					require.NoError(t, err)
					originalReceipt, err = r.ApplyFenced(claim, head, records, nil, sig)
				} else {
					_, err = r.Apply(head, records, nil, sig)
				}
				require.NoError(t, err)
				originalNote, err = r.CheckpointNote()
				require.NoError(t, err)
			}
			head, err := r.State()
			require.NoError(t, err)
			require.NoError(t, r.Close())
			r = nil
			change := func(ctx context.Context, previous *cosign.Signer, selected *cosign.Signer) (checkpoint.State, cosign.Signature, error) {
				return ReplaceSigner(ctx, logPath, statePath, origin, ca.PublicName(), ca.Public(), selected, 8, 8,
					previous.PublicName(), previous.Public())
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			_, _, err = change(cancelled, old, next)
			require.ErrorIs(t, err, context.Canceled)
			_, _, err = change(t.Context(), old, changeTestSigner(t, old.PublicName()))
			require.Error(t, err, "a different key cannot reuse the previous ID")
			if !mode.empty {
				_, _, err = change(t.Context(), changeTestSigner(t, old.PublicName()), next)
				require.Error(t, err, "the existing checkpoint must verify under the supplied old key")
			}
			state, signature, err := change(t.Context(), old, next)
			require.NoError(t, err)
			require.Equal(t, head, state)
			beforeRead, err := os.ReadFile(statePath)
			require.NoError(t, err)
			savedNote, err := ReadPreparedCheckpoint(t.Context(), statePath, origin, ca.PublicName(), next.PublicName(), ca.Public(), next.Public())
			require.NoError(t, err)
			_, err = ReadPreparedCheckpoint(t.Context(), statePath, origin, ca.PublicName(), old.PublicName(), ca.Public(), old.Public())
			require.Error(t, err, "the old signer cannot observe a replacement under a different identity")
			_, err = ReadPreparedCheckpoint(cancelled, statePath, origin, ca.PublicName(), next.PublicName(), ca.Public(), next.Public())
			require.ErrorIs(t, err, context.Canceled)
			afterRead, err := os.ReadFile(statePath)
			require.NoError(t, err)
			require.Equal(t, sha256.Sum256(beforeRead), sha256.Sum256(afterRead), "observation cannot write the mirror state")
			if mode.empty {
				require.Empty(t, signature.Bytes)
				require.Empty(t, savedNote)
			} else {
				require.NoError(t, cosign.Verify(next.Public(), signature, origin, 0, state.Size, state.Root))
				_, _, err = cosign.ParseCheckpointNote(originalNote, origin, old.PublicName(), old.Public())
				require.NoError(t, err, "the previously delivered proof is unchanged")
			}
			wrong, err := Open(logPath, statePath, origin, ca.PublicName(), ca.Public(), old, 8, 8)
			require.Error(t, err)
			require.Nil(t, wrong)
			r, err = Open(logPath, statePath, origin, ca.PublicName(), ca.Public(), next, 8, 8)
			require.NoError(t, err)
			retained, err := r.log.Identity()
			require.NoError(t, err)
			require.Equal(t, identity, retained)
			state, err = r.State()
			require.NoError(t, err)
			require.Equal(t, head, state)
			if !mode.empty {
				require.True(t, r.HasEntry(0))
				note, err := r.CheckpointNote()
				require.NoError(t, err)
				require.Equal(t, savedNote, note, "lost output is read from the durable result, never signed again")
				_, _, err = cosign.ParseCheckpointNote(note, origin, next.PublicName(), next.Public())
				require.NoError(t, err)
				if mode.fenced {
					receipt, found, err := r.LookupEffect(claim.ID)
					require.NoError(t, err)
					require.True(t, found && receipt.Complete)
					require.Equal(t, originalReceipt, receipt.Bytes)
				}
			}
			require.NoError(t, r.Close())
			r = nil
			_, _, err = change(t.Context(), next, changeTestSigner(t, old.PublicName()))
			require.Error(t, err, "retired names retain their key binding")
			_, _, err = change(t.Context(), old, next)
			require.Error(t, err, "a completed change is not replayed from an obsolete configuration")
		})
	}
}

func TestReplicaSignerChangeRefusesPending(t *testing.T) {
	dir := t.TempDir()
	logPath, statePath := filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db")
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	ca := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.1")
	old := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.2")
	next := changeTestSigner(t, "oid/1.3.6.1.4.1.32473.3")
	r, err := Open(logPath, statePath, origin, ca.PublicName(), ca.Public(), old, 8, 8)
	require.NoError(t, err)
	head := checkpoint.Candidate{
		State:        checkpoint.State{Origin: origin, Size: 1, Root: merkle.LeafHash([]byte("pending entry"))},
		PreviousRoot: merkle.EmptyHash(),
	}
	sig, err := ca.Sign(origin, 42, 0, 1, head.Root)
	require.NoError(t, err)
	require.NoError(t, r.StageCheckpoint(head, nil, sig))
	require.NoError(t, r.Close())
	_, _, err = ReplaceSigner(t.Context(), logPath, statePath, origin, ca.PublicName(), ca.Public(), next, 8, 8,
		old.PublicName(), old.Public())
	require.Error(t, err)
	r, err = Open(logPath, statePath, origin, ca.PublicName(), ca.Public(), old, 8, 8)
	require.NoError(t, err)
	defer func() { require.NoError(t, r.Close()) }()
	retained, _, found, err := r.Pending()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, head, retained)
}
