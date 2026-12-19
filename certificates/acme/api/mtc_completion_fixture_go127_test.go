// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type completionGuard struct{ store *guard.Store }

// The issuer still selects the MTC role, but exposes no revocation capability.
type orderOnlyMTCIssuer struct{ acme.MTCOrderIssuer }

func (g completionGuard) Reserve(_ context.Context, id [32]byte,
	candidate checkpoint.Candidate, proof []merkle.Hash,
) (guard.Reservation, error) {
	return g.store.Reserve(id, candidate, proof)
}

func (g completionGuard) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return g.store.Lookup(id)
}

func (g completionGuard) Latest(context.Context) (guard.Reservation, bool, error) {
	return g.store.Latest()
}

func (g completionGuard) Confirm(_ context.Context, id [32]byte) error {
	return g.store.Confirm(id)
}

type completionMirror struct{ replica *mirror.Replica }

func (m completionMirror) State(context.Context) (checkpoint.State, error) {
	return m.replica.State()
}

func (m completionMirror) Apply(_ context.Context, candidate checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, signature cosign.Signature,
) (cosign.Signature, error) {
	return m.replica.Apply(candidate, records, proof, signature)
}

func (m completionMirror) LatestSignature(context.Context) (checkpoint.State,
	cosign.Signature, bool, error,
) {
	return m.replica.LatestSignature()
}

func (m completionMirror) SignSubtree(_ context.Context, state checkpoint.State,
	signature cosign.Signature, start, end uint64, hash merkle.Hash,
	proof []merkle.Hash,
) (cosign.Signature, error) {
	return m.replica.SignSubtree(state, signature, start, end, hash, proof)
}
