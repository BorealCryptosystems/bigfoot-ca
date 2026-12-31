// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package cosign

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

const noteOrigin = "oid/ca.0.1"
const noteName = "oid/ca"

func signedNoteFixture(t testing.TB, size uint64) ([]byte, []byte, *mldsa.PublicKey) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	signer, err := NewSigner(noteName, key)
	require.NoError(t, err)
	root := merkle.LeafHash([]byte("test"))
	body, err := NoteText(noteOrigin, size, root)
	require.NoError(t, err)
	sig, err := signer.Sign(noteOrigin, 100, 0, size, root)
	require.NoError(t, err)
	line, err := signer.NoteLine(sig)
	require.NoError(t, err)
	return append(body, '\n'), line, signer.Public()
}

func TestCheckpointNoteFraming(t *testing.T) {
	t.Run("duplicate_before_key", func(t *testing.T) {
		body, line, pub := signedNoteFixture(t, 1)
		_, alternate, _ := signedNoteFixture(t, 1)
		require.NotEqual(t, line, alternate)
		verified := 0
		count := func(k *mldsa.PublicKey, s Signature, origin string, start, end uint64, root merkle.Hash) error {
			verified++
			return Verify(k, s, origin, start, end, root)
		}
		for _, second := range [][]byte{line, alternate} {
			note := bytes.Join([][]byte{body, line, second}, nil)
			_, err := CheckpointSignerPresent(note, noteName)
			require.ErrorIs(t, err, ErrInvalid)
			_, _, err = ParseCheckpointNote(note, noteOrigin, noteName, pub)
			require.ErrorIs(t, err, ErrInvalid)
			_, _, err = parseCheckpointNote(note, noteOrigin, noteName, pub, count)
			require.ErrorIs(t, err, ErrInvalid)
			require.Zero(t, verified)
		}
		_, _, err := parseCheckpointNote(bytes.Join([][]byte{body, line}, nil), noteOrigin, noteName, pub, count)
		require.NoError(t, err)
		require.Equal(t, 1, verified)
	})
	t.Run("framing", checkCheckpointFraming)
}

func checkCheckpointFraming(t *testing.T) {
	body, line, pub := signedNoteFixture(t, merkle.MaxTreeSize)
	valid := bytes.Join([][]byte{body, line}, nil)
	state, sig, err := ParseCheckpointNote(valid, noteOrigin, noteName, pub)
	require.NoError(t, err)
	require.Equal(t, merkle.MaxTreeSize, state.Size)
	require.Equal(t, noteName, sig.Name)
	present, err := CheckpointSignerPresent(valid, "oid/absent")
	require.NoError(t, err)
	require.False(t, present)
	present, err = CheckpointSignerPresent(valid, noteName)
	require.NoError(t, err)
	require.True(t, present)
	for _, truncated := range [][]byte{nil, body, valid[:len(valid)-1], bytes.Replace(valid, line, []byte("— oid/ca \n"), 1), bytes.Join([][]byte{valid, line}, nil)} {
		_, err := CheckpointSignerPresent(truncated, noteName)
		require.ErrorIs(t, err, ErrInvalid)
	}
	fields := bytes.Split(bytes.TrimSpace(line), []byte(" "))
	require.Len(t, fields, 3)
	decoded, err := base64.StdEncoding.DecodeString(string(fields[2]))
	require.NoError(t, err)
	wrongID := bytes.Clone(decoded)
	wrongID[0] ^= 1
	replaceRaw := func(raw []byte) []byte {
		return bytes.Replace(valid, fields[2], []byte(base64.StdEncoding.EncodeToString(raw)), 1)
	}
	// The signature and the body parser are tested independently.
	// Zero and out-of-range tree sizes have no valid signing operation.
	one, oneLine, onePub := signedNoteFixture(t, 1)
	validOne := bytes.Join([][]byte{one, oneLine}, nil)
	_, _, err = ParseCheckpointNote(validOne, noteOrigin, noteName, onePub)
	require.NoError(t, err)
	root := bytes.Split(one, []byte("\n"))[2]
	for label, badBody := range map[string][]byte{
		"zero":         bytes.Replace(one, []byte("\n1\n"), []byte("\n0\n"), 1),
		"leading zero": bytes.Replace(one, []byte("\n1\n"), []byte("\n01\n"), 1),
		"too large":    bytes.Replace(one, []byte("\n1\n"), []byte("\n281474976710656\n"), 1),
		"16 digits":    bytes.Replace(one, []byte("\n1\n"), []byte("\n1000000000000000\n"), 1),
		// Strict base64 accepts CR, so only the canonical round-trip rejects it.
		"noncanonical root": bytes.Replace(one, root, append(bytes.Clone(root), '\r'), 1),
		"extension NUL":     bytes.Replace(one, []byte("\n\n"), []byte("\nfield\x00\n\n"), 1),
		"extension CR":      bytes.Replace(one, []byte("\n\n"), []byte("\nfield\r\n\n"), 1),
	} {
		_, err := parseCheckpointBody(string(badBody[:len(badBody)-1]), noteOrigin)
		require.ErrorIs(t, err, ErrInvalid, label)
		_, _, err = ParseCheckpointNote(bytes.Join([][]byte{badBody, oneLine}, nil), noteOrigin, noteName, onePub)
		require.ErrorIs(t, err, ErrInvalid, label)
	}
	for _, control := range []byte{' ', '\t', '\r', 0} {
		extra := append([]byte("— unknown AA"), control, '=', '=', '\n')
		note := bytes.Join([][]byte{valid, extra}, nil)
		_, err := CheckpointSignerPresent(note, noteName)
		require.ErrorIs(t, err, ErrInvalid, control)
		_, _, err = ParseCheckpointNote(note, noteOrigin, noteName, pub)
		require.ErrorIs(t, err, ErrInvalid, control)
	}
	invalid := map[string][]byte{
		"missing signature": bytes.Replace(valid, line, []byte("— oid/ca\n"), 1),
		"wrong key ID":      replaceRaw(wrongID),
		"short signature":   replaceRaw(decoded[:len(decoded)-1]),
		"merged line":       bytes.Join([][]byte{valid, []byte("— "), line}, nil),
		"duplicate":         bytes.Join([][]byte{valid, line}, nil),
	}
	for label, note := range invalid {
		_, _, err := ParseCheckpointNote(note, noteOrigin, noteName, pub)
		require.ErrorIs(t, err, ErrInvalid, label)
	}
}

func FuzzCheckpointNoteFraming(f *testing.F) {
	body, line, key := signedNoteFixture(f, 1)
	f.Add([]byte{})
	f.Add([]byte("— "))
	f.Add([]byte("— oid/ca AA==\n"))
	f.Add([]byte("— oid/other AA==\n"))
	f.Add([]byte("\n"))
	f.Fuzz(func(t *testing.T, tail []byte) {
		if len(tail) > 16384 {
			return
		}
		// A mutated body can only be accepted if the parsed tree is
		// exactly the one covered by the original signature.
		mutated := bytes.Join([][]byte{tail, []byte("\n\n"), line}, nil)
		if state, _, err := ParseCheckpointNote(mutated, noteOrigin, noteName, key); err == nil {
			if state.Size != 1 || state.Origin != noteOrigin || state.Root != merkle.LeafHash([]byte("test")) {
				t.Fatal("changed signed state accepted")
			}
		}
		note := bytes.Join([][]byte{body, line, tail}, nil)
		present, err := CheckpointSignerPresent(note, noteName)
		_, _, parseErr := ParseCheckpointNote(note, noteOrigin, noteName, key)
		if parseErr == nil && (err != nil || !present) {
			t.Fatal("signed checkpoint without a unique signature")
		}
		// An arbitrary tail need not end with a newline. Place both
		// complete signature lines before it so they are never merged.
		duplicate := bytes.Join([][]byte{body, line, line, tail}, nil)
		if _, _, err := ParseCheckpointNote(duplicate, noteOrigin, noteName, key); err == nil {
			t.Fatal("accepted a repeated signer")
		}
	})
}
