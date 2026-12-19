// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// Log owns checkpoint transitions and immutable proof reads. Implementations
// must make each publication atomic within their selected persistence domain.
type Log interface {
	BindWorker() bool
	FencedCheckpointsReady() bool
	Published() (checkpoint.State, error)
	Pending() (ledger.Prepared, bool, error)
	Prepare(uint64) (ledger.Prepared, bool, error)
	PrepareFenced(effect.Claimer, uint64) (ledger.Prepared, bool, effect.Claim, error)
	MirrorRecords(uint64, uint64, int) ([]ledger.Record, error)
	MirrorRecordsBounded(uint64, uint64, int, int64) ([]ledger.Record, error)
	RootAt(uint64) (merkle.Hash, error)
	ConsistencyProof(uint64, uint64) ([]merkle.Hash, error)
	Publish(ledger.Prepared, guard.Reservation, cosign.Signature,
		cosign.Signature, *mldsa.PublicKey, *mldsa.PublicKey) error
	PublishFenced(effect.Claimer, ledger.Prepared, guard.Reservation,
		cosign.Signature, cosign.Signature, *mldsa.PublicKey,
		*mldsa.PublicKey) (effect.Claim, error)
}

// SigningView owns the CA signature history in an independent restoration
// domain. A replay must return the exact earlier signature without a new HSM call.
type SigningView interface {
	State() (checkpoint.State, bool, error)
	LatestSignature() (checkpoint.State, cosign.Signature, bool, error)
	FencedSignature([32]byte, checkpoint.Candidate) (cosign.Signature, error)
	FencedPublicKeyBytes() []byte
	CheckpointSignClaim(uint64, [32]byte, checkpoint.Candidate,
		[]merkle.Hash, uint64) (effect.Claim, error)
	SignCheckpoint(context.Context, [32]byte, checkpoint.Candidate,
		[]merkle.Hash, uint64) (cosign.Signature, error)
	SignCheckpointFenced(context.Context, effect.Claimer, [32]byte,
		checkpoint.Candidate, []merkle.Hash, uint64) (
		cosign.Signature, effect.Claim, error)
}

var _ Log = (*ledger.Journal)(nil)
var _ Log = (*ledger.NoSQLJournal)(nil)
var _ SigningView = (*cosign.View)(nil)
var _ SigningView = (*cosign.NoSQLView)(nil)
