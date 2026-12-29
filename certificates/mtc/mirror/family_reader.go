// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql/database"
)

// FamilyReader exposes only an existing log's public data. It borrows the
// family's stores, holds no private signer and cannot enable a protocol,
// append, refresh a signature or close the physical owner.
type FamilyReader struct {
	replica *Replica
}

// Reader selects an existing log without initialization. Unlike State on a
// future FamilyLog, it never fabricates an empty public log for discovery.
func (f *Family) Reader(number uint16) (*FamilyReader, error) {
	log, err := f.Log(number)
	if err != nil {
		return nil, err
	}
	r, err := log.readReplica()
	if err != nil || r == nil {
		return nil, errors.Join(ErrReplica, err)
	}
	return &FamilyReader{replica: r}, nil
}

// ReaderByOriginHash resolves the canonical C2SP public address. The index is
// published with each genesis and current-log catalog update. Unknown hashes
// never create a log, and a stored index cannot substitute another origin.
func (f *Family) ReaderByOriginHash(hash [sha256.Size]byte) (*FamilyReader, error) {
	if f == nil || f.state == nil {
		return nil, ErrReplica
	}
	var number uint16
	err := f.state.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		value, err := tx.Get(mirrorFamilyTable, hash[:])
		if err != nil || len(value) != 2 {
			return errors.Join(ErrReplica, err)
		}
		number = binary.BigEndian.Uint16(value)
		if number < f.layout.First || number > f.layout.Last || sha256.Sum256([]byte(f.origin(number))) != hash {
			return ErrReplica
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return f.Reader(number)
}

// Identity returns the log origin and CA verification identity, or empty
// values for an uninitialized reader. Public keys must not be mutated.
func (r *FamilyReader) Identity() (string, string, *mldsa.PublicKey) {
	if r == nil {
		return "", "", nil
	}
	return r.replica.Identity()
}

// MirrorIdentity returns the verification identity recorded for this log,
// including a closed log's original identity. The key must not be mutated.
func (r *FamilyReader) MirrorIdentity() (string, *mldsa.PublicKey) {
	if r == nil {
		return "", nil
	}
	return r.replica.MirrorIdentity()
}

// State reads the durable mirrored head; an invalid reader or store fails.
func (r *FamilyReader) State() (checkpoint.State, error) {
	if r == nil || r.replica == nil {
		return checkpoint.State{}, ErrReplica
	}
	return r.replica.State()
}

// CheckpointNote returns an owned copy of the original verified receipt.
// Pending or inconsistent receipts fail without requesting another signature.
func (r *FamilyReader) CheckpointNote() ([]byte, error) {
	if r == nil || r.replica == nil {
		return nil, ErrReplica
	}
	return r.replica.CheckpointNote()
}

// Tile reads a C2SP hash tile within a mirrored checkpoint boundary. Invalid
// coordinates or unavailable data fail; returned bytes belong to the caller.
func (r *FamilyReader) Tile(level uint8, index uint64, width uint16) ([]byte, error) {
	if r == nil || r.replica == nil {
		return nil, ErrReplica
	}
	return r.replica.Tile(level, index, width)
}

// EntryBundleLimited reads a C2SP entry tile, bounding the encoded response
// by maxBytes before allocation. Returned bytes belong to the caller.
func (r *FamilyReader) EntryBundleLimited(index uint64, width uint16, maxBytes int) ([]byte, error) {
	if r == nil || r.replica == nil {
		return nil, ErrReplica
	}
	return r.replica.EntryBundleLimited(index, width, maxBytes)
}
