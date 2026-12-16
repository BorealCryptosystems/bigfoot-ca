// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package cosign implements the ML-DSA-44 subtree signature message used by
// MTC -09 and the C2SP transparency log cosignature profile.
package cosign

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strconv"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrInvalid = errors.New("mtc cosign: invalid subtree or identity")

const label = "subtree/v1\n\x00"

// Message is the exact TLS presentation-language serialization of
// CosignedSubtree in MTC -09 section 5.3.1.
func Message(name, origin string, timestamp, start, end uint64, hash merkle.Hash) ([]byte, error) {
	if !validName(name) || !validName(origin) || !merkle.ValidSubtree(start, end) ||
		start == end || (timestamp != 0 && start != 0) || timestamp > 1<<63-1 {
		return nil, ErrInvalid
	}
	data := make([]byte, 0, len(label)+2+len(name)+len(origin)+8*3+32)
	data = append(data, label...)
	data = append(data, byte(len(name)))
	data = append(data, name...)
	data = binary.BigEndian.AppendUint64(data, timestamp)
	data = append(data, byte(len(origin)))
	data = append(data, origin...)
	data = binary.BigEndian.AppendUint64(data, start)
	data = binary.BigEndian.AppendUint64(data, end)
	data = append(data, hash[:]...)
	return data, nil
}

func validName(value string) bool {
	if len(value) == 0 || len(value) > 255 {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// NoteText is the unsigned three-line C2SP checkpoint body. Signatures are
// separated from these lines by one empty line.
func NoteText(origin string, size uint64, root merkle.Hash) ([]byte, error) {
	if !validName(origin) || size > merkle.MaxTreeSize ||
		(size == 0 && root != merkle.EmptyHash()) {
		return nil, ErrInvalid
	}
	encodedRoot := base64.StdEncoding.EncodeToString(root[:])
	text := origin + "\n" + strconv.FormatUint(size, 10) + "\n" + encodedRoot + "\n"
	return []byte(text), nil
}

// KeyID is the four-byte identifier for an ML-DSA-44 C2SP note signature.
func KeyID(name string, public []byte) ([4]byte, error) {
	if !validName(name) || len(public) != 1312 {
		return [4]byte{}, ErrInvalid
	}
	h := sha256.New()
	_, _ = h.Write([]byte(name))
	_, _ = h.Write([]byte{'\n', 0x06})
	_, _ = h.Write(public)
	var id [4]byte
	copy(id[:], h.Sum(nil))
	return id, nil
}

// NoteLine encodes the 4-byte key ID, timestamp and ML-DSA-44 signature.
func NoteLine(name string, public []byte, timestamp uint64, signature []byte) ([]byte, error) {
	if len(signature) != 2420 || timestamp > 1<<63-1 {
		return nil, ErrInvalid
	}
	id, err := KeyID(name, public)
	if err != nil {
		return nil, err
	}
	data := make([]byte, 4+8+len(signature))
	copy(data[:4], id[:])
	binary.BigEndian.PutUint64(data[4:12], timestamp)
	copy(data[12:], signature)
	line := "— " + name + " " + base64.StdEncoding.EncodeToString(data) + "\n"
	return []byte(line), nil
}
