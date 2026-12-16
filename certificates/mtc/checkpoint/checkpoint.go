// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package checkpoint defines the authenticated tree state shared by the MTC
// issuance log, continuity guard, and cosigners.
package checkpoint

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrInvalid = errors.New("mtc checkpoint: invalid tree state")

// State is a complete tree root. Origin is the C2SP log origin, not a URL.
// A nonempty state must be compared with a trusted predecessor before use.
type State struct {
	Origin string
	Size   uint64
	Root   merkle.Hash
}

// Candidate identifies a checkpoint and its expected predecessor. It does
// not itself prove consistency; the guard verifies the supplied Merkle proof.
type Candidate struct {
	State
	PreviousSize uint64
	PreviousRoot merkle.Hash
}

func (s State) Validate() error {
	if len(s.Origin) == 0 || len(s.Origin) > 255 ||
		s.Size > merkle.MaxTreeSize ||
		(s.Size == 0 && s.Root != merkle.EmptyHash()) {
		return ErrInvalid
	}
	for _, r := range s.Origin {
		if r < 0x21 || r > 0x7e {
			return ErrInvalid
		}
	}
	return nil
}

func (c Candidate) Validate() error {
	if err := c.State.Validate(); err != nil {
		return err
	}
	if c.Size == 0 || c.PreviousSize >= c.Size ||
		(c.PreviousSize == 0 && c.PreviousRoot != merkle.EmptyHash()) {
		return ErrInvalid
	}
	return nil
}

// ID is the stable retry identifier for one exact candidate. It is scoped to
// the origin and predecessor and carries no secret or bearer authority.
func (c Candidate) ID() ([32]byte, error) {
	if err := c.Validate(); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-checkpoint/v1\x00"))
	_, _ = h.Write([]byte{byte(len(c.Origin))})
	_, _ = h.Write([]byte(c.Origin))
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], c.Size)
	_, _ = h.Write(number[:])
	_, _ = h.Write(c.Root[:])
	binary.BigEndian.PutUint64(number[:], c.PreviousSize)
	_, _ = h.Write(number[:])
	_, _ = h.Write(c.PreviousRoot[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return id, nil
}
