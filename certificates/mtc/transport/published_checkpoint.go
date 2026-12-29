// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
)

// publishedCheckpoint reads the immutable original signatures, not the signing
// views that may already have advanced to an unpublished next candidate. The
// stored note is untrusted until both configured signers authenticate its exact
// state. No remote request or signing operation is performed.
func (config PrivateDistribution) publishedCheckpoint() (checkpoint.State, []byte, error) {
	if nilDistributionStore(config.Journal) ||
		config.CAPublic == nil || config.MirrorPublic == nil ||
		bytes.Equal(config.CAPublic.Bytes(), config.MirrorPublic.Bytes()) {
		return checkpoint.State{}, nil, ErrRemote
	}
	origin, err := certificate.LogOrigin(config.CAID, config.LogNumber)
	if err != nil {
		return checkpoint.State{}, nil, errors.Join(err, ErrRemote)
	}
	state, note, found, err := config.Journal.PublishedCheckpoint()
	if err != nil || !found || state.Size == 0 || state.Origin != origin ||
		len(note) == 0 || len(note) > config.Limits.MaxResponseBytes {
		return checkpoint.State{}, nil, errors.Join(err, ErrRemote)
	}
	if config.Journal.FencedCheckpointsReady() {
		if config.ConfirmedCheckpoint == nil {
			return checkpoint.State{}, nil, ErrRemote
		}
		confirmed, exists, err := config.ConfirmedCheckpoint()
		if err != nil || !exists || confirmed != state {
			return checkpoint.State{}, nil, errors.Join(ErrRemote, err)
		}
	}
	caName, err := certificate.Name(config.CAID)
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	mirrorName, err := certificate.Name(config.MirrorID)
	if err != nil || caName == mirrorName {
		return checkpoint.State{}, nil, errors.Join(err, ErrRemote)
	}
	caState, _, err := cosign.ParseCheckpointNote(note, state.Origin, caName, config.CAPublic)
	if err != nil || caState != state {
		return checkpoint.State{}, nil, errors.Join(err, ErrRemote)
	}
	mirrorState, _, err := cosign.ParseCheckpointNote(note, state.Origin, mirrorName, config.MirrorPublic)
	if err != nil || mirrorState != state {
		return checkpoint.State{}, nil, errors.Join(err, ErrRemote)
	}
	return state, note, nil
}
