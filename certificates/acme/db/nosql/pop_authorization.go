// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// An authorization can terminate either side of the signing boundary. The
// proof and the active slot belong to the order, not to an individual name.
func (db *DB) terminatePoPAuthorization(ctx context.Context, az *acme.Authorization, kind authorizationUpdateKind) error {
	if !(kind == authorizationUpdateGeneral && az.Status == acme.StatusDeactivated ||
		kind == authorizationUpdateExpired && az.Status == acme.StatusInvalid) {
		return acme.NewErrorISE("PoP authorization requires an atomic transition")
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return err
	}
	defer db.clearPoPSQLGeneration()
	current, err := db.getPoPDBAuthz(ctx, az.ID)
	if err != nil {
		return err
	}
	if current.PoPOrderID == "" || current.AccountID != az.AccountID ||
		current.Identifier != az.Identifier || current.Wildcard != az.Wildcard {
		return acme.NewError(acme.ErrorUnauthorizedType, "PoP authorization binding changed")
	}
	if current.Status == az.Status {
		return nil
	}
	if current.Status != acme.StatusPending && current.Status != acme.StatusValid {
		return acme.NewError(acme.ErrorMalformedType, "PoP authorization is already terminal")
	}
	order, err := db.getPoPDBOrder(ctx, current.PoPOrderID)
	if err != nil {
		return err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		!containsPoPID(order.AuthorizationIDs, current.ID) || order.AccountID != current.AccountID {
		return acme.NewErrorISE("PoP authorization order is inconsistent")
	}
	var guard *poPTimeGuard
	if kind == authorizationUpdateExpired {
		now, err := db.orderNow(ctx)
		if err != nil {
			return err
		}
		if current.ExpiresAt.IsZero() || now.Before(current.ExpiresAt) {
			return acme.NewErrorISE("PoP authorization has not expired")
		}
		guard = &poPTimeGuard{deadline: current.ExpiresAt}
	}
	next := current.clone()
	next.Status = az.Status
	if order.Status == acme.StatusValid || order.Status == acme.StatusInvalid {
		db.authzIndexMu.Lock()
		defer db.authzIndexMu.Unlock()
		tx := new(database.Tx)
		if err := db.stagePoPAuthorizationContext(ctx, tx, next); err != nil {
			return err
		}
		if db.sqlShared && guard != nil {
			tx.AssertAtOrAfterServerTime(guard.deadline)
		}
		return db.updatePoPAtomicContext(ctx, tx)
	}
	proof, slot, err := db.activePoPChallenge(ctx, order)
	if err != nil {
		return err
	}
	var removeReservation string
	switch order.Status {
	case acme.StatusProcessing:
		trace, err := db.readPoPTraceContext(ctx, order.ID)
		if err != nil {
			return err
		}
		if !trace.matchesOrder(order) {
			return acme.NewErrorISE("PoP authorization lacks an issuance trace")
		}
		if trace.Engaged {
			return db.finishPoPIncidentContext(ctx, order, proof, slot, trace, next, guard)
		}
		removeReservation = order.ID
	case acme.StatusReady, acme.StatusPending:
		if err := db.ensurePoPTraceAbsentContext(ctx, order.ID); err != nil {
			return err
		}
	default:
		return acme.NewErrorISE("PoP authorization has an invalid order state")
	}
	invalid := order.clone()
	invalid.Status = acme.StatusInvalid
	invalid.Error = acme.NewError(acme.ErrorOrderNotReadyType, "PoP authorization is no longer valid")
	if proof.Status == acme.StatusPending {
		proof.Status = acme.StatusInvalid
		proof.PoPVerifier = nil
	} else {
		proof = nil
	}
	return db.commitPoPTransitionWithGuardContext(ctx, slot, nil, next, invalid, proof, true, removeReservation, guard)
}
