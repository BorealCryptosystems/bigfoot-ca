// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import "context"

type crlPopulation interface {
	CRLOrigin(context.Context) (string, error)
	ContainsCRLSerial(context.Context, uint64) (bool, error)
}

// CRLOrigin identifies the stable CRL slot independently of this issuer's
// selected journal. Family-capable storage owns that binding; a single-log
// store retains its existing origin. No persistent state is changed here.
func (issuer *Issuer) CRLOrigin(ctx context.Context) (string, error) {
	if issuer == nil || ctx == nil || nilStore(issuer.journal) {
		return "", ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if population, ok := issuer.journal.(crlPopulation); ok {
		return population.CRLOrigin(ctx)
	}
	state, err := issuer.journal.State()
	if err != nil {
		return "", err
	}
	if state.Origin == "" {
		return "", ErrInvalid
	}
	return state.Origin, ctx.Err()
}

// ContainsCRLSerial filters the complete CA revocation population. It is
// deliberately separate from MatchesCompletedCertificate, which authorizes
// revocation against one exact issuance journal and its stored DER.
func (issuer *Issuer) ContainsCRLSerial(ctx context.Context, serial uint64) (bool, error) {
	if issuer == nil || ctx == nil || nilStore(issuer.journal) {
		return false, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if population, ok := issuer.journal.(crlPopulation); ok {
		return population.ContainsCRLSerial(ctx, serial)
	}
	found, err := issuer.ContainsCompletedSerial(serial)
	if err != nil {
		return false, err
	}
	return found, ctx.Err()
}
