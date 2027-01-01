// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func TestFrozenCheckpointFile(t *testing.T) {
	f := generationFilePolicy(t)
	raw, err := os.ReadFile(f.policy)
	require.NoError(t, err)
	name := filepath.Join(t.TempDir(), "packet.json")
	run := func(p truststate.GenerationLiveEvidenceV1, mode string) error {
		t.Helper()
		data, err := json.Marshal(p)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(name, data, 0600))
		flags := append(f.identityFlags(), "--log-number=1", mode, name, f.configuration, f.anchor)
		_, err = runGenerationCLI(t, mtcTrustCheckpointCommand(), flags...)
		return err
	}
	require.NoError(t, run(signedNextCheckpoint(t, f, raw), "--apply"))
	other := signedCheckpointAt(t, f, raw, merkle.LeafHash([]byte("other")))
	// The unsolicited subtree does not negate a signed disagreement.
	other.Log.Subtrees = f.proof.Subtrees
	before := f.snapshotFiles(t)
	require.ErrorIs(t, run(other, "--preview"), truststate.ErrDivergence)
	require.Equal(t, before, f.snapshotFiles(t))
	require.ErrorIs(t, run(other, "--apply"), truststate.ErrDivergence)
	third := signedCheckpointAt(t, f, raw, merkle.LeafHash([]byte("third")))
	frozen := f.snapshotFiles(t)
	require.ErrorIs(t, run(third, "--preview"), truststate.ErrDivergence)
	require.Equal(t, frozen, f.snapshotFiles(t))
	require.ErrorIs(t, run(third, "--apply"), truststate.ErrDivergence)
	state, err := truststate.OpenGenerationFilesForUpdate(t.Context(), f.configuration, f.anchor, f.document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, state.Close()) })
	alarm, err := state.PendingConflict(t.Context(), 1)
	require.NoError(t, err)
	require.NotEmpty(t, alarm.Additional)
	_, err = state.OpenVerifier(t.Context(), 1, nil, time.Now())
	require.ErrorIs(t, err, truststate.ErrDivergence)
}
