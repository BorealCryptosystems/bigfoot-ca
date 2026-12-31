// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ledger_test

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

// Key rotation replaces the complete current note under a distinct signer
// ID. An older closed journal retains its original note and mirror key.
func TestNoSQLFamilyRotatedCheckpoint(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			for _, duplicate := range []bool{false, true} {
				checkRotatedCheckpoint(t, driver, duplicate)
			}
		})
	}
}

func checkRotatedCheckpoint(t *testing.T, driver string, duplicate bool) {
	t.Helper()
	x := newRotationFixture(t, driver)
	old := x.publish(t, 1, x.append(t, 1))
	require.Equal(t, uint16(2), x.rotate(t, 1))
	x.publish(t, 2, x.append(t, 2))
	change := mirrorReplacement(t, x, 2)
	nextID := []byte{1, 2, 5}
	name, err := certificate.Name(nextID)
	require.NoError(t, err)
	newSigner := func() *cosign.Signer {
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		signer, err := cosign.NewSigner(name, k)
		require.NoError(t, err)
		return signer
	}
	next := newSigner()
	head := change.Head
	line := func(signer *cosign.Signer) []byte {
		signature, err := signer.Sign(head.Origin, 47, 0, head.Size, head.Root)
		require.NoError(t, err)
		b, err := signer.NoteLine(signature)
		require.NoError(t, err)
		return b
	}
	body, err := cosign.NoteText(head.Origin, head.Size, head.Root)
	require.NoError(t, err)
	change.Note = append(append(append(body, '\n'), line(x.ca)...), line(next)...)
	if duplicate {
		// Seed an ambiguous stored note at the NoSQL layer. An ordinary
		// authorized rotation never emits a second line under this name.
		change.Note = append(change.Note, line(newSigner())...)
	}
	_, err = x.family.ReplaceCurrentMirror(t.Context(), x.owner, change, [][]byte{familyRoleTable}, mirrorRoleChange("mtc-authority"))
	require.NoError(t, err)
	x.reopen(t)
	assertMirrorReplacement(t, x.family, x.owner, change, true)
	closed, err := x.family.Closed(t.Context(), 1, x.ca.Public())
	require.NoError(t, err)
	require.Equal(t, old, closed.Note)
	require.Equal(t, x.mirrorSigner.Public().Bytes(), closed.MirrorPublic)

	number, err := x.family.Rotate(t.Context(), 2, x.views, x.ca.Public(), nextID, next.Public())
	if duplicate {
		require.ErrorIs(t, err, ledger.ErrCorrupt)
		require.ErrorIs(t, err, cosign.ErrInvalid)
		require.Zero(t, number)
		assertMirrorReplacement(t, x.family, x.owner, change, true)
		return
	}
	require.NoError(t, err)
	require.Equal(t, uint16(3), number)
	x.reopen(t)
	closed, err = x.family.Closed(t.Context(), 2, x.ca.Public())
	require.NoError(t, err)
	require.Equal(t, change.Note, closed.Note)
	require.Equal(t, nextID, closed.MirrorID)
	require.Equal(t, next.Public().Bytes(), closed.MirrorPublic)
}
