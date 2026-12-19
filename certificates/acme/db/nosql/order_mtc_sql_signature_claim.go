// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/smallstep/nosql/database"
)

const maxMTCACMEEffectClaimBytes = 1024

var mtcACMEEffectClaimPrefix = []byte("mtc-acme-effect-v1|")

type mtcACMEEffectClaim struct {
	Version      int               `json:"version"`
	OrderID      string            `json:"orderID"`
	AccountID    string            `json:"accountID"`
	RequestID    [sha256.Size]byte `json:"requestID"`
	CSRHash      [sha256.Size]byte `json:"csrHash"`
	EffectID     [sha256.Size]byte `json:"effectID"`
	EffectKind   byte              `json:"effectKind"`
	EffectDigest [sha256.Size]byte `json:"effectDigest"`
	Generation   uint64            `json:"generation"`
}

type mtcSQLBaseEffectClaimer interface {
	effect.Claimer
	CompletedEffect([sha256.Size]byte) (effect.Claim, []byte, error)
	ClaimWithGuard(effect.Claim, *database.Tx, time.Time) error
	ClaimHistoricalWithGuard(effect.Claim, *database.Tx,
		effect.Claim, effect.Claim, [sha256.Size]byte,
		[sha256.Size]byte) error
	SharesAuthorityStore(*authoritydb.DB) bool
}

type mtcACMECompletionClaimer struct {
	store   *DB
	ctx     context.Context
	ref     ledger.ACMEOrderRef
	base    mtcSQLBaseEffectClaimer
	proofMu sync.Mutex
	proof   *issuer.CompletionEvidence
}

// NewMTCCompletionEffectClaimer binds a local journal reference to the same
// SQL store used by the authority's pinned effect claimer. Reading a proven
// historical result requires no active account; Claim rechecks authorization.
func (db *DB) NewMTCCompletionEffectClaimer(ctx context.Context,
	ref ledger.ACMEOrderRef, authorityStore authoritydb.AuthDB,
	base effect.Claimer,
) (issuer.CompletionEffectClaimer, error) {
	if db == nil || ctx == nil || ctx.Err() != nil || !db.sqlShared ||
		!db.SharesAuthorityStore(authorityStore) ||
		!validAccountOrderID(ref.OrderID) ||
		!validAccountOrderID(ref.AccountID) ||
		!validAccountOrderProvisionerID(ref.ProvisionerID) ||
		ref.RequestID == [sha256.Size]byte{} ||
		ref.CSRHash == [sha256.Size]byte{} ||
		base == nil || base.Generation() == 0 {
		return nil, errors.New("MTC ACME SQL completion claimer is unavailable")
	}
	guarded, ok := base.(mtcSQLBaseEffectClaimer)
	owned, storeOK := authorityStore.(*authoritydb.DB)
	if !ok || !storeOK || owned == nil ||
		!guarded.SharesAuthorityStore(owned) {
		return nil, errors.New("MTC ACME SQL effect guard is unavailable")
	}
	return &mtcACMECompletionClaimer{
		store: db, ctx: ctx, ref: ref, base: guarded,
	}, nil
}

func (c *mtcACMECompletionClaimer) Generation() uint64 {
	if c == nil || c.base == nil {
		return 0
	}
	return c.base.Generation()
}

func (c *mtcACMECompletionClaimer) Result(claim effect.Claim) ([]byte, bool, error) {
	if c == nil || c.base == nil {
		return nil, false, effect.ErrInvalid
	}
	return c.base.Result(claim)
}

func (c *mtcACMECompletionClaimer) Complete(claim effect.Claim, result []byte) error {
	if c == nil || c.base == nil {
		return effect.ErrInvalid
	}
	return c.base.Complete(claim, result)
}

func (c *mtcACMECompletionClaimer) CompletedEffect(id [sha256.Size]byte) (
	effect.Claim, []byte, error,
) {
	if c == nil || c.base == nil {
		return effect.Claim{}, nil, effect.ErrInvalid
	}
	return c.base.CompletedEffect(id)
}

func (c *mtcACMECompletionClaimer) PrepareCertificatePersistence(
	evidence issuer.CompletionEvidence,
) error {
	if c == nil || c.ctx == nil || c.ctx.Err() != nil ||
		evidence.RequestID != c.ref.RequestID ||
		!evidence.Certificate.Valid() ||
		evidence.Certificate.Kind != ledger.SaveCompletedEffectKind ||
		evidence.Certificate.Generation != c.Generation() ||
		!evidence.CA.Valid() ||
		evidence.CA.Kind != cosign.SubtreeSignEffectKind ||
		!evidence.Mirror.Valid() ||
		evidence.Mirror.Kind != mirror.SubtreeEffectKind ||
		evidence.CAResultHash == [sha256.Size]byte{} ||
		evidence.MirrorResultHash == [sha256.Size]byte{} {
		return effect.ErrInvalid
	}
	c.proofMu.Lock()
	defer c.proofMu.Unlock()
	if c.proof != nil && *c.proof != evidence {
		return effect.ErrConflict
	}
	copy := evidence
	c.proof = &copy
	return nil
}

func mtcACMEEffectClaimKey(orderID string, effectID [sha256.Size]byte) ([]byte, error) {
	if !validAccountOrderID(orderID) || effectID == [sha256.Size]byte{} {
		return nil, effect.ErrInvalid
	}
	key := make([]byte, 0, len(mtcACMEEffectClaimPrefix)+len(orderID)+1+64)
	key = append(key, mtcACMEEffectClaimPrefix...)
	key = append(key, orderID...)
	key = append(key, '|')
	return hex.AppendEncode(key, effectID[:]), nil
}

// Claim authorizes a new signature effect only under current account and
// order conditions. A completion record may instead use two exact historical
// signature claims prepared after DER verification. A failed or uncertain
// update never grants a second signature attempt.
func (c *mtcACMECompletionClaimer) Claim(claim effect.Claim) error {
	if c == nil || c.store == nil || c.ctx == nil ||
		c.ctx.Err() != nil || c.base == nil ||
		!claim.Valid() || claim.Generation != c.Generation() ||
		(claim.Kind != cosign.SubtreeSignEffectKind &&
			claim.Kind != mirror.SubtreeEffectKind &&
			claim.Kind != ledger.SaveCompletedEffectKind) {
		return effect.ErrInvalid
	}
	var evidence *issuer.CompletionEvidence
	if claim.Kind == ledger.SaveCompletedEffectKind {
		c.proofMu.Lock()
		if c.proof != nil {
			copy := *c.proof
			evidence = &copy
		}
		c.proofMu.Unlock()
		if evidence == nil || evidence.Certificate != claim {
			return effect.ErrInvalid
		}
	}
	db := c.store
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	order, err := db.getDBOrder(c.ctx, c.ref.OrderID)
	if err != nil {
		return err
	}
	if order.AccountID != c.ref.AccountID ||
		order.ProvisionerID != c.ref.ProvisionerID ||
		order.Status != acme.StatusProcessing ||
		order.CertificateID != "" || order.MTC == nil ||
		!order.MTC.Valid() ||
		order.MTC.RequestID != c.ref.RequestID ||
		order.MTC.CSRHash != c.ref.CSRHash ||
		len(order.coreRaw) == 0 || len(order.stateRaw) == 0 ||
		len(order.indexRaw) == 0 {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"MTC ACME signature order is not authorized")
	}
	now, err := db.orderNow(c.ctx)
	if err != nil {
		return err
	}
	if claim.Kind != ledger.SaveCompletedEffectKind &&
		!now.Before(order.ExpiresAt) {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"MTC ACME order expired before signature claim")
	}
	if claim.Kind == ledger.SaveCompletedEffectKind &&
		!now.Before(order.ExpiresAt) {
		return c.claimHistoricalCompletion(order, claim, evidence)
	}
	guard := new(database.Tx)
	guard.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	guard.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	guard.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	guard.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	authorizationDeadline, err := db.compareOrderAuthorizationAtTx(guard,
		order, now)
	if err != nil {
		if claim.Kind == ledger.SaveCompletedEffectKind {
			return c.claimHistoricalCompletion(order, claim, evidence)
		}
		return err
	}
	deadline := order.ExpiresAt
	if authorizationDeadline.Before(deadline) {
		deadline = authorizationDeadline
	}
	key, err := mtcACMEEffectClaimKey(order.ID, claim.ID)
	if err != nil {
		return err
	}
	record, err := c.marshalEffectClaim(order, claim)
	if err != nil {
		return err
	}
	guard.Cmp(orderV3MetaTable, key, nil)
	guard.Set(orderV3MetaTable, key, record)
	return c.base.ClaimWithGuard(claim, guard, deadline)
}

func (c *mtcACMECompletionClaimer) claimHistoricalCompletion(
	order *dbOrder, claim effect.Claim,
	evidence *issuer.CompletionEvidence,
) error {
	if c == nil || c.store == nil || order == nil ||
		claim.Kind != ledger.SaveCompletedEffectKind || evidence == nil ||
		evidence.Certificate != claim {
		return effect.ErrInvalid
	}
	guard := new(database.Tx)
	guard.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	guard.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	guard.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	guard.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	if err := c.verifyHistoricalCompletion(evidence, guard); err != nil {
		return err
	}
	key, err := mtcACMEEffectClaimKey(order.ID, claim.ID)
	if err != nil {
		return err
	}
	record, err := c.marshalEffectClaim(order, claim)
	if err != nil {
		return err
	}
	guard.Cmp(orderV3MetaTable, key, nil)
	guard.Set(orderV3MetaTable, key, record)
	return c.base.ClaimHistoricalWithGuard(claim, guard,
		evidence.CA, evidence.Mirror,
		evidence.CAResultHash, evidence.MirrorResultHash)
}

func (c *mtcACMECompletionClaimer) verifyHistoricalCompletion(
	evidence *issuer.CompletionEvidence, guard *database.Tx,
) error {
	if c == nil || evidence == nil || guard == nil ||
		c.store == nil || c.base == nil {
		return effect.ErrInvalid
	}
	getter, ok := c.store.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded MTC ACME engagement reads are unavailable")
	}
	for _, signed := range []struct {
		claim effect.Claim
		hash  [sha256.Size]byte
	}{
		{evidence.CA, evidence.CAResultHash},
		{evidence.Mirror, evidence.MirrorResultHash},
	} {
		key, err := mtcACMEEffectClaimKey(c.ref.OrderID, signed.claim.ID)
		if err != nil {
			return err
		}
		wire, err := getter.GetBounded(orderV3MetaTable, key,
			maxMTCACMEEffectClaimBytes)
		if err != nil {
			return err
		}
		var marker mtcACMEEffectClaim
		if canonicalOrderJSON(wire, &marker,
			maxMTCACMEEffectClaimBytes) != nil ||
			marker.Version != 1 ||
			marker.OrderID != c.ref.OrderID ||
			marker.AccountID != c.ref.AccountID ||
			marker.RequestID != c.ref.RequestID ||
			marker.CSRHash != c.ref.CSRHash ||
			marker.EffectID != signed.claim.ID ||
			marker.EffectKind != signed.claim.Kind ||
			marker.EffectDigest != signed.claim.Digest ||
			marker.Generation != signed.claim.Generation {
			return effect.ErrConflict
		}
		guard.Cmp(orderV3MetaTable, key, wire)
		completed, result, err := c.base.CompletedEffect(signed.claim.ID)
		if err != nil || completed != signed.claim ||
			len(result) == 0 || sha256.Sum256(result) != signed.hash {
			return effect.ErrUnresolved
		}
	}
	return nil
}

func (c *mtcACMECompletionClaimer) marshalEffectClaim(order *dbOrder,
	claim effect.Claim,
) ([]byte, error) {
	return marshalOrderJSON(mtcACMEEffectClaim{
		Version: 1, OrderID: order.ID, AccountID: order.AccountID,
		RequestID: c.ref.RequestID, CSRHash: c.ref.CSRHash,
		EffectID: claim.ID, EffectKind: claim.Kind,
		EffectDigest: claim.Digest, Generation: claim.Generation,
	}, maxMTCACMEEffectClaimBytes)
}
