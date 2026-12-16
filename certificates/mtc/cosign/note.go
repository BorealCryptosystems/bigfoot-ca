// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// ParseCheckpointNote accepts a C2SP signed checkpoint with extension lines
// and unknown signature lines. It requires a valid ML-DSA-44 signature from
// the configured CA cosigner over the exact tree state.
func ParseCheckpointNote(data []byte, origin, caName string,
	caPublic *mldsa.PublicKey,
) (checkpoint.State, Signature, error) {
	separator := bytes.Index(data, []byte("\n\n"))
	if separator < 0 || !bytes.HasSuffix(data, []byte{'\n'}) ||
		caPublic == nil || !validName(origin) || !validName(caName) {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	body := string(data[:separator+1])
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) < 3 || lines[0] != origin || lines[1] == "" ||
		len(lines[1]) > 15 || (len(lines[1]) > 1 && lines[1][0] == '0') {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || size > merkle.MaxTreeSize || size == 0 {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	rootBytes, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(rootBytes) != 32 ||
		base64.StdEncoding.EncodeToString(rootBytes) != lines[2] {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	var root merkle.Hash
	copy(root[:], rootBytes)
	state := checkpoint.State{Origin: origin, Size: size, Root: root}
	if state.Validate() != nil {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	for _, extension := range lines[3:] {
		if extension == "" || strings.ContainsAny(extension, "\r\x00") {
			return checkpoint.State{}, Signature{}, ErrInvalid
		}
	}
	keyID, err := KeyID(caName, caPublic.Bytes())
	if err != nil {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	var found Signature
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
		if len(raw) < 4 || !bytes.Equal(raw[:4], keyID[:]) {
			continue
		}
		if len(raw) != 4+8+mldsa.MLDSA44SignatureSize {
			return checkpoint.State{}, Signature{}, ErrInvalid
		}
		candidate := Signature{
			Name: caName, Timestamp: binary.BigEndian.Uint64(raw[4:12]),
			Bytes: append([]byte(nil), raw[12:]...),
		}
		if Verify(caPublic, candidate, origin, 0, size, root) != nil {
			return checkpoint.State{}, Signature{}, ErrInvalid
		}
		found = candidate
	}
	if found.Bytes == nil {
		return checkpoint.State{}, Signature{}, ErrInvalid
	}
	return state, found, nil
}
