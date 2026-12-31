// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// ErrRejectedVote distinguishes a structurally complete, non-verifying
// vote from a malformed checkpoint. It never authorizes a signature.
var ErrRejectedVote = fmt.Errorf("%w: rejected checkpoint vote", ErrInvalid)

// CheckpointSignerPresent reports whether exactly one signature line
// names this approved signer. It checks framing and rejects duplicates,
// without authenticating anything. Verify every present signature with
// ParseCheckpointNote, even when the signer is optional.
func CheckpointSignerPresent(data []byte, name string) (bool, error) {
	_, lines, ok := bytes.Cut(data, []byte("\n\n"))
	if !ok || len(lines) == 0 || lines[len(lines)-1] != '\n' || !validName(name) {
		return false, ErrInvalid
	}
	found := false
	for len(lines) > 0 {
		line, rest, _ := bytes.Cut(lines, []byte("\n"))
		lines = rest
		field, ok := bytes.CutPrefix(line, []byte("— "))
		signer, signature, hasSignature := bytes.Cut(field, []byte(" "))
		if !ok || !hasSignature || len(signer) == 0 || len(signature) == 0 || bytes.ContainsAny(signature, " \t\r\x00") {
			return false, ErrInvalid
		}
		if string(signer) != name {
			continue
		}
		if found {
			return false, ErrInvalid
		}
		found = true
	}
	return found, nil
}

// ParseCheckpointNote accepts a C2SP signed checkpoint with extension lines
// and unknown signature lines. It requires a valid ML-DSA-44 signature from
// the configured CA cosigner over the exact tree state.
func ParseCheckpointNote(data []byte, origin, caName string,
	caPublic *mldsa.PublicKey,
) (checkpoint.State, Signature, error) {
	return parseCheckpointNote(data, origin, caName, caPublic, Verify)
}

func parseCheckpointNote(data []byte, origin, caName string, caPublic *mldsa.PublicKey,
	verify func(*mldsa.PublicKey, Signature, string, uint64, uint64, merkle.Hash) error,
) (checkpoint.State, Signature, error) {
	// Reject duplicate lines before doing any public-key work, even
	// when they are byte-identical or refer to different key IDs.
	if present, err := CheckpointSignerPresent(data, caName); err != nil || !present {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	separator := bytes.Index(data, []byte("\n\n"))
	if separator < 0 || !bytes.HasSuffix(data, []byte{'\n'}) ||
		caPublic == nil || !validName(origin) || !validName(caName) {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	state, err := parseCheckpointBody(string(data[:separator+1]), origin)
	if err != nil {
		return checkpoint.State{}, Signature{}, err
	}
	keyID, err := KeyID(caName, caPublic.Bytes())
	if err != nil {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(data[separator+2:]), "\n"), "\n") {
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 || parts[0] != "—" {
			return checkpoint.State{}, Signature{}, ErrInvalid
		}
		if parts[1] != caName {
			continue
		}
		raw, decodeErr := base64.StdEncoding.Strict().DecodeString(parts[2])
		if decodeErr != nil || base64.StdEncoding.EncodeToString(raw) != parts[2] {
			return checkpoint.State{}, Signature{}, ErrInvalid
		}
		if len(raw) != 4+8+mldsa.MLDSA44SignatureSize || binary.BigEndian.Uint64(raw[4:12]) == 0 {
			return checkpoint.State{}, Signature{}, ErrInvalid
		}
		candidate := Signature{
			Name: caName, Timestamp: binary.BigEndian.Uint64(raw[4:12]),
			Bytes: append([]byte(nil), raw[12:]...),
		}
		if !bytes.Equal(raw[:4], keyID[:]) || verify(caPublic, candidate, origin, 0, state.Size, state.Root) != nil {
			return checkpoint.State{}, Signature{}, ErrRejectedVote
		}
		return state, candidate, nil
	}
	return checkpoint.State{}, Signature{}, ErrInvalid
}

// Validate the canonical checkpoint bytes independently of key processing.
func parseCheckpointBody(body, origin string) (checkpoint.State, error) {
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) < 3 || lines[0] != origin || lines[1] == "" ||
		len(lines[1]) > 15 || (len(lines[1]) > 1 && lines[1][0] == '0') {
		return checkpoint.State{}, ErrInvalid
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || size > merkle.MaxTreeSize || size == 0 {
		return checkpoint.State{}, ErrInvalid
	}
	rootBytes, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(rootBytes) != 32 ||
		base64.StdEncoding.EncodeToString(rootBytes) != lines[2] {
		return checkpoint.State{}, ErrInvalid
	}
	var root merkle.Hash
	copy(root[:], rootBytes)
	state := checkpoint.State{Origin: origin, Size: size, Root: root}
	if state.Validate() != nil {
		return checkpoint.State{}, ErrInvalid
	}
	for _, extension := range lines[3:] {
		if extension == "" || strings.ContainsAny(extension, "\r\x00") {
			return checkpoint.State{}, ErrInvalid
		}
	}
	return state, nil
}
