// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// updatePoPIdentifierChallenge commits the result of an existing ACME name
// challenge together with the authorization and order it belongs to. DNS,
// HTTP, and TLS-ALPN validation still use their established validators.
func (db *DB) updatePoPIdentifierChallenge(ctx context.Context,
	result *acme.Challenge,
) error {
	return retryPoPSQLConflictError(ctx, db, func() error {
		return db.updatePoPIdentifierChallengeOnce(ctx, result)
	})
}

func (db *DB) updatePoPIdentifierChallengeOnce(ctx context.Context,
	result *acme.Challenge,
) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if ctx == nil || result == nil ||
		result.ID == "" || result.AuthorizationID == "" {
		return acme.NewError(acme.ErrorMalformedType,
			"invalid PoP identifier challenge result")
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return err
	}
	defer db.clearPoPSQLGeneration()
	old, err := db.getPoPDBChallenge(ctx, result.ID)
	if err != nil {
		return err
	}
	if old.PoPOrderID == "" || old.PoPAuthzID != result.AuthorizationID ||
		old.AccountID != result.AccountID || old.Type == acme.POP01 {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"identifier challenge does not belong to this PoP order")
	}
	authorization, err := db.getPoPDBAuthz(ctx, old.PoPAuthzID)
	if err != nil {
		return err
	}
	order, err := db.getPoPDBOrder(ctx, old.PoPOrderID)
	if err != nil {
		return err
	}
	if authorization.PoPOrderID != order.ID ||
		authorization.AccountID != order.AccountID ||
		old.AccountID != order.AccountID ||
		!containsPoPID(authorization.ChallengeIDs, old.ID) ||
		!containsPoPID(order.AuthorizationIDs, authorization.ID) ||
		order.PoP == nil || !order.PoP.Valid() {
		return acme.NewErrorISE("PoP identifier state linkage is corrupt")
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	if !now.Before(order.ExpiresAt) {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP order has expired")
	}
	guard := &poPTimeGuard{deadline: order.ExpiresAt, before: true}
	if old.Status != acme.StatusPending ||
		authorization.Status != acme.StatusPending ||
		order.Status != acme.StatusPending {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP identifier challenge is no longer pending")
	}
	if result.Type != old.Type || result.Token != old.Token ||
		result.Value != old.Value ||
		(result.Status != acme.StatusPending &&
			result.Status != acme.StatusValid &&
			result.Status != acme.StatusInvalid) {
		return acme.NewError(acme.ErrorMalformedType,
			"PoP identifier challenge result changed its binding")
	}
	nextChallenge := old.clone()
	nextChallenge.Status = result.Status
	nextChallenge.Error = result.Error
	nextChallenge.ValidatedAt = result.ValidatedAt
	if result.Status != acme.StatusValid && result.Status != acme.StatusInvalid {
		return db.commitPoPTransitionWithGuardContext(ctx, 0, nextChallenge,
			nil, nil, nil, false, "", guard)
	}
	nextAuthorization := authorization.clone()
	nextOrder := order.clone()
	if result.Status == acme.StatusValid {
		nextAuthorization.Status = acme.StatusValid
		nextAuthorization.Error = nil
		ready, err := db.poPAuthorizationsReady(ctx, nextOrder,
			nextAuthorization)
		if err != nil {
			return err
		}
		if ready {
			nextOrder.Status = acme.StatusReady
		}
	} else {
		allFailed := true
		for _, id := range authorization.ChallengeIDs {
			if id == old.ID {
				continue
			}
			other, err := db.getPoPDBChallenge(ctx, id)
			if err != nil {
				return err
			}
			if other.PoPOrderID != order.ID ||
				other.PoPAuthzID != authorization.ID {
				return acme.NewErrorISE("PoP identifier challenge link is corrupt")
			}
			if other.Status != acme.StatusInvalid {
				allFailed = false
			}
		}
		if allFailed {
			nextAuthorization.Status = acme.StatusInvalid
			nextOrder.Status = acme.StatusInvalid
			nextOrder.Error = acme.NewError(acme.ErrorUnauthorizedType,
				"ACME identifier authorization failed")
		}
	}
	consume := nextOrder.Status == acme.StatusInvalid
	if consume {
		popChallenge, slot, err := db.activePoPChallenge(ctx, order)
		if err != nil {
			return err
		}
		popChallenge.PoPVerifier = nil
		if popChallenge.Status == acme.StatusPending {
			popChallenge.Status = acme.StatusInvalid
		}
		return db.commitPoPTransitionWithGuardContext(ctx, slot, nextChallenge,
			nextAuthorization, nextOrder, popChallenge, true, "", guard)
	}
	return db.commitPoPTransitionWithGuardContext(ctx, 0, nextChallenge,
		nextAuthorization, nextOrder, nil, false, "", guard)
}

func (db *DB) activePoPChallenge(ctx context.Context,
	order *dbOrder,
) (*dbChallenge, int, error) {
	return db.activePoPChallengeAtCapacity(ctx, order, db.popCapacity)
}

func (db *DB) activePoPChallengeAtCapacity(ctx context.Context,
	order *dbOrder, capacity int,
) (*dbChallenge, int, error) {
	for _, id := range order.AuthorizationIDs {
		authorization, err := db.getPoPDBAuthz(ctx, id)
		if err != nil {
			return nil, 0, err
		}
		if authorization.Identifier.Type != acme.PoP {
			continue
		}
		if len(authorization.ChallengeIDs) != 1 {
			return nil, 0, acme.NewErrorISE("PoP challenge binding is corrupt")
		}
		challenge, err := db.getPoPDBChallenge(ctx,
			authorization.ChallengeIDs[0])
		if err != nil {
			return nil, 0, err
		}
		if challenge.Type != acme.POP01 ||
			challenge.PoPOrderID != order.ID ||
			challenge.PoPAuthzID != authorization.ID ||
			challenge.AccountID != order.AccountID {
			return nil, 0, acme.NewErrorISE("PoP challenge binding is corrupt")
		}
		if len(challenge.PoPVerifier) != 0 &&
			len(challenge.PoPVerifier) != 32 ||
			challenge.PoPSlot < 0 || challenge.PoPSlot >= capacity {
			return nil, 0, acme.NewErrorISE("PoP verifier state is corrupt")
		}
		ref, err := db.readPoPSlotContext(ctx, challenge.PoPSlot)
		if err != nil {
			return nil, 0, err
		}
		if ref.Version != 1 ||
			ref.OrderID != order.ID || ref.ChallengeID != challenge.ID {
			return nil, 0, acme.NewErrorISE("PoP active index is corrupt")
		}
		return challenge, challenge.PoPSlot, nil
	}
	return nil, 0, acme.NewErrorISE("PoP authorization is missing")
}
