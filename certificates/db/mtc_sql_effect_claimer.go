// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql/database"
)

type mtcSQLEffectClaimer struct {
	store      *DB
	bucket     []byte
	generation uint64
}

// NewMTCSQLEffectClaimer binds the authority's active SQL generation to the
// effect API. It grants no claim until Claim succeeds on the pinned lease.
func (db *DB) NewMTCSQLEffectClaimer(bucket []byte) (effect.Claimer, error) {
	if db == nil || db.DB == nil || len(bucket) == 0 || len(bucket) > 255 {
		return nil, effect.ErrInvalid
	}
	fence := db.authorityFence.Load()
	if fence == nil || !bytes.Equal(bucket, fence.bucket) {
		return nil, ErrMTCSQLEffectConflict
	}
	var owner struct {
		Generation uint64 `json:"generation"`
	}
	if json.Unmarshal(fence.expected, &owner) != nil || owner.Generation == 0 {
		return nil, ErrMTCSQLEffectConflict
	}
	return &mtcSQLEffectClaimer{
		store: db, bucket: bytes.Clone(bucket), generation: owner.Generation,
	}, nil
}

func (c *mtcSQLEffectClaimer) Generation() uint64 {
	if c == nil {
		return 0
	}
	return c.generation
}

// SharesJournalStore binds a journal transition to this claimer's exact
// authority store, rather than to another SQL connection or owner.
func (c *mtcSQLEffectClaimer) SharesJournalStore(store database.DB) bool {
	return c != nil && c.store != nil && c.store == store &&
		c.generation != 0
}

// LatestConfirmedCheckpoint returns the authority SQL confirmation used by
// same-store landmark allocation. It performs no publication or new effect.
func (c *mtcSQLEffectClaimer) LatestConfirmedCheckpoint() (
	checkpoint.State, bool, error,
) {
	if c == nil || c.store == nil || c.generation == 0 {
		return checkpoint.State{}, false, effect.ErrInvalid
	}
	record, found, err := c.store.ReadMTCSQLConfirmedCheckpoint(c.bucket)
	if err != nil || !found {
		return checkpoint.State{}, found, err
	}
	state := checkpoint.State{
		Origin: record.Origin,
		Size:   record.Size,
		Root:   record.Root,
	}
	if err := state.Validate(); err != nil {
		return checkpoint.State{}, false, err
	}
	return state, true, nil
}

// SharesAuthorityStore prevents an ACME wrapper from guarding a claim on a
// different SQL authority connection or generation owner.
func (c *mtcSQLEffectClaimer) SharesAuthorityStore(store *DB) bool {
	return c != nil && store != nil && c.store == store &&
		c.generation != 0
}

func (c *mtcSQLEffectClaimer) Claim(claim effect.Claim) error {
	if c == nil || claim.Generation != c.generation {
		return effect.ErrInvalid
	}
	return c.store.ClaimMTCSQLEffect(c.bucket, claim)
}

// ClaimWithGuard commits ACME authorization and a signature claim on the
// owner's pinned SQL lease. Callers must not invoke the signer on any error.
func (c *mtcSQLEffectClaimer) ClaimWithGuard(claim effect.Claim,
	guard *database.Tx, deadline time.Time,
) error {
	if c == nil || claim.Generation != c.generation {
		return effect.ErrInvalid
	}
	return c.store.ClaimMTCSQLEffectWithGuard(c.bucket, claim, guard, deadline)
}

// ClaimHistoricalWithGuard permits only a locally completed certificate
// whose exact earlier signature engagements remain protected by ACME CAS.
func (c *mtcSQLEffectClaimer) ClaimHistoricalWithGuard(claim effect.Claim,
	guard *database.Tx, caClaim, mirrorClaim effect.Claim,
	caResultHash, mirrorResultHash [32]byte,
) error {
	if c == nil || claim.Generation != c.generation {
		return effect.ErrInvalid
	}
	return c.store.ClaimMTCSQLEffectHistoricalWithGuard(c.bucket, claim,
		guard, caClaim, mirrorClaim, caResultHash, mirrorResultHash)
}

func (c *mtcSQLEffectClaimer) Result(claim effect.Claim) ([]byte, bool, error) {
	if c == nil || claim.Generation != c.generation {
		return nil, false, effect.ErrInvalid
	}
	return c.store.MTCSQLEffectResult(c.bucket, claim)
}

// CompletedEffect reads an exact historical result with its original claim.
// It never reserves an effect and cannot reconcile an incomplete old claim.
func (c *mtcSQLEffectClaimer) CompletedEffect(id [32]byte) (
	effect.Claim, []byte, error,
) {
	if c == nil || c.store == nil {
		return effect.Claim{}, nil, effect.ErrInvalid
	}
	return c.store.ReadMTCSQLCompletedEffect(c.bucket, id)
}

func (c *mtcSQLEffectClaimer) Complete(claim effect.Claim,
	result []byte,
) error {
	if c == nil || claim.Generation != c.generation {
		return effect.ErrInvalid
	}
	return c.store.RecordMTCSQLEffectResult(c.bucket, claim, result)
}
