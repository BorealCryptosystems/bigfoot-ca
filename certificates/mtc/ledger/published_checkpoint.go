// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var publishedCheckpointKey = []byte("published-checkpoint")

const maxPublishedCheckpointBytes = stateBytes + effect.MaxPublicNoteBytes

// The original signatures are committed with the published head. A signing
// view may then advance without destroying the last published statement.
// This record makes no new assertion about freshness.
func encodePublishedCheckpoint(prepared Prepared, ca, mirror cosign.Signature,
	caPublic, mirrorPublic *mldsa.PublicKey,
) ([]byte, error) {
	state := prepared.Candidate.State
	if !validPrepared(prepared) || state.Size == 0 ||
		caPublic == nil || mirrorPublic == nil || ca.Name == mirror.Name ||
		bytes.Equal(caPublic.Bytes(), mirrorPublic.Bytes()) ||
		cosign.Verify(caPublic, ca, state.Origin, 0, state.Size, state.Root) != nil ||
		cosign.Verify(mirrorPublic, mirror, state.Origin, 0, state.Size, state.Root) != nil {
		return nil, ErrConflict
	}
	text, err := cosign.NoteText(state.Origin, state.Size, state.Root)
	if err != nil {
		return nil, err
	}
	caLine, err := cosign.NoteLine(ca.Name, caPublic.Bytes(), ca.Timestamp, ca.Bytes)
	if err != nil {
		return nil, err
	}
	mirrorLine, err := cosign.NoteLine(mirror.Name, mirrorPublic.Bytes(), mirror.Timestamp, mirror.Bytes)
	if err != nil {
		return nil, err
	}
	wire := encodeNoSQLPublished(state)
	wire = append(wire, text...)
	wire = append(wire, '\n')
	wire = append(wire, caLine...)
	wire = append(wire, mirrorLine...)
	if len(wire) > maxPublishedCheckpointBytes {
		return nil, ErrLimit
	}
	return wire, nil
}

func decodePublishedCheckpoint(origin string, wire []byte) (checkpoint.State, []byte, error) {
	if len(wire) <= stateBytes || len(wire) > maxPublishedCheckpointBytes {
		return checkpoint.State{}, nil, ErrCorrupt
	}
	state, err := decodePublishedState(origin, wire[:stateBytes])
	if err != nil || state.Size == 0 {
		return checkpoint.State{}, nil, errors.Join(err, ErrCorrupt)
	}
	header, err := cosign.NoteText(origin, state.Size, state.Root)
	if err != nil || !bytes.HasPrefix(wire[stateBytes:], append(header, '\n')) {
		return checkpoint.State{}, nil, errors.Join(err, ErrCorrupt)
	}
	return state, bytes.Clone(wire[stateBytes:]), nil
}

// PublishedCheckpoint reads the original note committed with the local
// publication. The caller must authenticate both signatures with its configured
// trust keys and apply its freshness policy before serving the note as current.
// The returned bytes are independent of storage and never invoke a signer.
func (j *Journal) PublishedCheckpoint() (checkpoint.State, []byte, bool, error) {
	if j == nil || j.db == nil {
		return checkpoint.State{}, nil, false, ErrCorrupt
	}
	var state checkpoint.State
	var note []byte
	var found bool
	err := j.readLimit(maxPublishedCheckpointBytes, func(tx database.ReadTransaction) error {
		meta := metaBucket
		published, err := decodePublished(tx)
		if err != nil {
			return err
		}
		wire, err := journalBoundedRecord(tx, meta, publishedCheckpointKey, maxPublishedCheckpointBytes)
		if err != nil {
			return err
		}
		if published.Size == 0 && wire == nil {
			state = published
			return nil
		}
		state, note, err = decodePublishedCheckpoint(j.origin, wire)
		if err != nil || state != published {
			return errors.Join(err, ErrCorrupt)
		}
		if err := requireJournalTables(tx, nodesBucket); err != nil {
			return err
		}
		root, err := hashRange(journalNodeReader(tx), 0, state.Size)
		if err != nil || root != state.Root {
			return errors.Join(err, ErrCorrupt)
		}
		found = true
		return nil
	})
	if err != nil {
		return checkpoint.State{}, nil, false, err
	}
	return state, note, found, nil
}

// PublishedCheckpoint reads one bounded, atomically committed publication
// through the authority's nosql handle. Concurrent later publication does not
// invalidate the returned immutable prefix; callers retain their monotonicity
// and trust checks. No native connection or signing operation is performed.
func (j *NoSQLJournal) PublishedCheckpoint() (checkpoint.State, []byte, bool, error) {
	if j == nil || j.db == nil {
		return checkpoint.State{}, nil, false, ErrCorrupt
	}
	published, err := j.Published()
	if err != nil {
		return checkpoint.State{}, nil, false, err
	}
	wire, found, err := j.readValue(publishedCheckpointKey, maxPublishedCheckpointBytes)
	if err != nil {
		return checkpoint.State{}, nil, false, err
	}
	if !found && published.Size == 0 {
		return published, nil, false, nil
	}
	state, note, err := decodePublishedCheckpoint(j.origin, wire)
	if err != nil || state.Size < published.Size {
		return checkpoint.State{}, nil, false, errors.Join(err, ErrCorrupt)
	}
	root, err := j.RootAt(state.Size)
	if err != nil || root != state.Root {
		return checkpoint.State{}, nil, false, errors.Join(err, ErrCorrupt)
	}
	_, end, err := j.PublicationInterval(state.Size - 1)
	if err != nil || end != state.Size {
		return checkpoint.State{}, nil, false, errors.Join(err, ErrCorrupt)
	}
	return state, note, true, nil
}
