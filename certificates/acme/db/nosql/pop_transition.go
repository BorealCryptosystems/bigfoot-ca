// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/smallstep/nosql/database"
)

// VerifyPoPChallenge consumes the verifier exactly once, even when the
// submitted proof is wrong. Its caller must authenticate the account and
// provisioner before this method; ownership is checked again here.
func (db *DB) VerifyPoPChallenge(ctx context.Context, authenticated *acme.Account,
	authorizationID, challengeID string, proof []byte,
) (*acme.Challenge, error) {
	return retryPoPSQLConflict(ctx, db, func() (*acme.Challenge, error) {
		return db.verifyPoPChallengeOnce(ctx, authenticated,
			authorizationID, challengeID, proof)
	})
}

func (db *DB) verifyPoPChallengeOnce(ctx context.Context, authenticated *acme.Account,
	authorizationID, challengeID string, proof []byte,
) (*acme.Challenge, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if ctx == nil || authenticated == nil ||
		authenticated.ID == "" || authenticated.Status != acme.StatusValid || len(proof) != sha256.Size ||
		authorizationID == "" || challengeID == "" {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"invalid PoP challenge request")
	}
	accountID := authenticated.ID
	// Use the same lock order as newOrder and deactivation. Shared SQL
	// writers are additionally fenced by the account row comparison.
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if !db.popSupported || !db.popReady || db.popCapacity <= 0 {
		return nil, acme.NewError(acme.ErrorNotImplementedType,
			"ACME PoP storage is unavailable")
	}
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return nil, err
	}
	defer db.clearPoPSQLGeneration()
	challenge, err := db.getPoPDBChallenge(ctx, challengeID)
	if err != nil {
		return nil, err
	}
	if challenge.Type != acme.POP01 || challenge.PoPOrderID == "" ||
		challenge.PoPAuthzID != authorizationID ||
		challenge.AccountID != accountID ||
		challenge.PoPSlot < 0 || challenge.PoPSlot >= db.popCapacity {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP challenge does not belong to this authorization")
	}
	authorization, err := db.getPoPDBAuthz(ctx, authorizationID)
	if err != nil {
		return nil, err
	}
	order, err := db.getPoPDBOrder(ctx, challenge.PoPOrderID)
	if err != nil {
		return nil, err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID || authorization.AccountID != accountID ||
		authorization.PoPOrderID != order.ID ||
		authorization.Identifier.Type != acme.PoP ||
		len(authorization.ChallengeIDs) != 1 ||
		authorization.ChallengeIDs[0] != challenge.ID ||
		!containsPoPID(order.AuthorizationIDs, authorization.ID) ||
		challenge.PoPKey != base64.RawURLEncoding.EncodeToString(order.PoP.SubjectSPKI) {
		return nil, acme.NewErrorISE("ACME PoP state linkage is corrupt")
	}
	account, accountRaw, err := db.readPoPAccountForMutation(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if !poPAccountMaySign(account, order.ProvisionerID, order.PoP) ||
		authenticated.ProvisionerID != order.ProvisionerID ||
		!matchesPoPAccountKey(authenticated.Key, authenticated.KeyGeneration, order.PoP) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"ACME PoP account or key is no longer authorized")
	}
	if challenge.Status != acme.StatusPending {
		if len(challenge.PoPVerifier) != 0 {
			return nil, acme.NewErrorISE("terminal PoP challenge retains a verifier")
		}
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"ML-KEM proof has already been consumed")
	}
	ref, err := db.readPoPSlotContext(ctx, challenge.PoPSlot)
	if err != nil {
		return nil, err
	}
	if ref.Version != 1 || ref.OrderID != order.ID ||
		ref.ChallengeID != challenge.ID ||
		!ref.ExpiresAt.Equal(order.ExpiresAt) ||
		len(challenge.PoPVerifier) != sha256.Size ||
		order.Status != acme.StatusPending ||
		authorization.Status != acme.StatusPending {
		return nil, acme.NewErrorISE("ACME PoP active state is corrupt")
	}
	var verifier [sha256.Size]byte
	copy(verifier[:], challenge.PoPVerifier)
	defer clear(verifier[:])
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, err
	}
	live := now.Before(order.ExpiresAt) && now.Before(authorization.ExpiresAt)
	valid := live && popkem.VerifyProof(verifier, proof)
	nextChallenge := challenge.clone()
	nextAuthorization := authorization.clone()
	nextOrder := order.clone()
	nextChallenge.PoPVerifier = nil
	if valid {
		nextChallenge.ValidatedAt = now.Format(time.RFC3339)
		nextChallenge.Status = acme.StatusValid
		nextAuthorization.Status = acme.StatusValid
		ready, err := db.poPAuthorizationsReady(ctx, nextOrder,
			nextAuthorization)
		if err != nil {
			return nil, err
		}
		if ready {
			nextOrder.Status = acme.StatusReady
		}
	} else {
		nextChallenge.Status = acme.StatusInvalid
		nextAuthorization.Status = acme.StatusInvalid
		nextOrder.Status = acme.StatusInvalid
		if live {
			nextChallenge.Error = acme.NewError(acme.ErrorBadPoPType, "PoP validation failed")
			nextOrder.Error = nextChallenge.Error
		} else {
			nextOrder.Error = acme.NewError(acme.ErrorOrderNotReadyType, "PoP authorization expired")
		}
	}
	guard := &poPTimeGuard{
		deadline:   order.ExpiresAt,
		before:     live,
		accountRaw: accountRaw,
	}
	if authorization.ExpiresAt.Before(guard.deadline) {
		guard.deadline = authorization.ExpiresAt
	}
	if err := db.commitPoPTransitionWithGuardContext(ctx, challenge.PoPSlot,
		nextChallenge, nextAuthorization, nextOrder, nil, !valid,
		"", guard); err != nil {
		return nil, err
	}
	storedChallenge, err := db.getPoPDBChallenge(ctx, challengeID)
	if err != nil {
		return nil, err
	}
	return storedChallenge.toACMEChallenge(authorizationID)
}

func containsPoPID(ids []string, id string) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

func (db *DB) poPAuthorizationsReady(ctx context.Context,
	order *dbOrder, changed *dbAuthz,
) (bool, error) {
	for _, id := range order.AuthorizationIDs {
		if changed != nil && id == changed.ID {
			if changed.Status != acme.StatusValid || !changed.ExpiresAt.Equal(order.ExpiresAt) {
				return false, nil
			}
			continue
		}
		other, err := db.getPoPDBAuthz(ctx, id)
		if err != nil {
			return false, err
		}
		if other.PoPOrderID != order.ID ||
			other.AccountID != order.AccountID {
			return false, acme.NewErrorISE("ACME PoP authorization link is corrupt")
		}
		if other.Status != acme.StatusValid || !other.ExpiresAt.Equal(order.ExpiresAt) {
			return false, nil
		}
	}
	return true, nil
}

func (db *DB) commitPoPTransition(slot int, challenge *dbChallenge,
	authorization *dbAuthz, order *dbOrder, consume bool,
) error {
	return db.commitPoPTransitionWithExtra(slot, challenge,
		authorization, order, nil, consume, "")
}

func (db *DB) commitPoPTransitionWithExtra(slot int, challenge *dbChallenge,
	authorization *dbAuthz, order *dbOrder, extra *dbChallenge,
	consume bool, deleteTrace string,
) error {
	return db.commitPoPTransitionWithGuard(slot, challenge,
		authorization, order, extra, consume, deleteTrace, nil)
}

type poPTimeGuard struct {
	// A proof response also requires the exact active account read for
	// this request to remain current through the transaction.
	accountRaw []byte
	deadline   time.Time
	before     bool
}

func (db *DB) commitPoPTransitionWithGuard(slot int, challenge *dbChallenge,
	authorization *dbAuthz, order *dbOrder, extra *dbChallenge,
	consume bool, deleteTrace string, guard *poPTimeGuard,
) error {
	return db.commitPoPTransitionWithGuardContext(context.Background(), slot, challenge, authorization, order, extra, consume, deleteTrace, guard)
}

func (db *DB) commitPoPTransitionWithGuardContext(ctx context.Context, slot int, challenge *dbChallenge,
	authorization *dbAuthz, order *dbOrder, extra *dbChallenge,
	consume bool, deleteTrace string, guard *poPTimeGuard,
) error {
	tx := new(database.Tx)
	if challenge != nil {
		encoded, err := json.Marshal(challenge)
		if err != nil {
			return err
		}
		tx.Set(challengeTable, []byte(challenge.ID), encoded)
	}
	if extra != nil {
		encoded, err := json.Marshal(extra)
		if err != nil {
			return err
		}
		tx.Set(challengeTable, []byte(extra.ID), encoded)
	}
	if authorization != nil {
		db.authzIndexMu.Lock()
		defer db.authzIndexMu.Unlock()
		if err := db.stagePoPAuthorizationContext(ctx, tx, authorization); err != nil {
			return err
		}
		if extra != nil && extra.Type == acme.POP01 && extra.Status == acme.StatusInvalid && extra.PoPAuthzID != authorization.ID {
			proof, err := db.getPoPDBAuthz(ctx, extra.PoPAuthzID)
			if err != nil {
				return err
			}
			if proof.AccountID != authorization.AccountID || proof.PoPOrderID != authorization.PoPOrderID ||
				proof.Status != acme.StatusPending || proof.Identifier.Type != acme.PoP ||
				len(proof.ChallengeIDs) != 1 || proof.ChallengeIDs[0] != extra.ID {
				return errors.New("ACME PoP proof termination is inconsistent")
			}
			proof.Status = acme.StatusInvalid
			if err := db.stagePoPAuthorizationContext(ctx, tx, proof); err != nil {
				return err
			}
		}
	}
	if order != nil {
		if err := db.putPoPOrderTransitionTxWithContext(ctx, tx, order, nil); err != nil {
			return err
		}
	}
	if consume {
		ref, err := db.readPoPSlotContext(ctx, slot)
		if err != nil {
			return err
		}
		if ref.Version != 1 || ref.OrderID == "" {
			return errors.New("ACME PoP active slot is unavailable")
		}
		storedOrder, err := db.getPoPDBOrder(ctx, ref.OrderID)
		if err != nil {
			return err
		}
		if storedOrder.PoP == nil ||
			(order != nil && order.ID != storedOrder.ID) {
			return errors.New("ACME PoP active order is unavailable")
		}
		accountSlots, err := db.readPoPAccountSlotsContext(ctx, storedOrder.AccountID,
			db.popCapacity)
		if err != nil {
			return err
		}
		accountSlots, err = removePoPAccountSlot(accountSlots,
			popAccountRef{Slot: slot, OrderID: ref.OrderID,
				ChallengeID: ref.ChallengeID})
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(accountSlots)
		if err != nil {
			return err
		}
		tx.Set(popAccountActiveTable, []byte(storedOrder.AccountID), encoded)
		tx.Del(popActiveTable, popSlotKey(slot))
	}
	if deleteTrace != "" {
		raw, err := db.getBoundedContext(ctx, popTraceTable, []byte(deleteTrace), maxPoPTraceBytes)
		if err != nil {
			return err
		}
		reserved, err := decodePoPTrace(deleteTrace, raw)
		if err != nil || reserved.Phase != popTraceReserved || reserved.Slot != slot ||
			order == nil || order.ID != deleteTrace || reserved.AccountID != order.AccountID ||
			reserved.ProvisionerID != order.ProvisionerID {
			return errors.New("ACME PoP reservation changed before invalidation")
		}
		if order.Replaces != "" && order.Status == acme.StatusInvalid {
			tx.Cmp(orderReplacementTable, []byte(order.Replaces), []byte(deleteTrace))
			tx.Del(orderReplacementTable, []byte(order.Replaces))
		}
		tx.Cmp(popTraceTable, []byte(deleteTrace), raw)
		tx.Del(popTraceTable, []byte(deleteTrace))
		tx.Del(popTraceDERTable, []byte(deleteTrace))
	}
	if db.sqlShared && guard != nil {
		if guard.accountRaw != nil {
			tx.Cmp(accountTable, []byte(order.AccountID), guard.accountRaw)
		}
		if guard.deadline.IsZero() {
			return errors.New("ACME PoP SQL time guard has no deadline")
		}
		if guard.before {
			tx.AssertBeforeServerTime(guard.deadline)
		} else {
			tx.AssertAtOrAfterServerTime(guard.deadline)
		}
	}
	if err := db.updatePoPAtomicContext(ctx, tx); err != nil {
		return err
	}
	return nil
}

// The caller holds authzIndexMu through the transaction commit.
func (db *DB) stagePoPAuthorization(tx *database.Tx, authorization *dbAuthz) error {
	return db.stagePoPAuthorizationContext(context.Background(), tx, authorization)
}

func (db *DB) stagePoPAuthorizationContext(ctx context.Context, tx *database.Tx, authorization *dbAuthz) error {
	prior, err := db.getBoundedContext(ctx, authzTable, []byte(authorization.ID),
		maxClassicSQLAuthorizationRecordBytes)
	if err != nil {
		return err
	}
	if err := checkStoredChallengeIDCount(prior); err != nil {
		return err
	}
	var old dbAuthz
	if err := json.Unmarshal(prior, &old); err != nil ||
		old.ID != authorization.ID ||
		old.AccountID != authorization.AccountID ||
		old.Identifier != authorization.Identifier ||
		old.Wildcard != authorization.Wildcard ||
		old.PoPOrderID != authorization.PoPOrderID ||
		!old.ExpiresAt.Equal(authorization.ExpiresAt) ||
		len(old.ChallengeIDs) > acme.MaxPoPIdentifiers {
		return errors.New("ACME PoP authorization transition is corrupt")
	}
	if authorization.Status == acme.StatusValid &&
		old.Status != acme.StatusPending && old.Status != acme.StatusValid ||
		old.Status == acme.StatusValid && authorization.Status == acme.StatusPending {
		return errors.New("ACME PoP authorization cannot return to a live state")
	}
	if old.Status != acme.StatusValid &&
		authorization.Status == acme.StatusValid {
		if err := db.addPoPNameIndexWrite(tx, authorization); err != nil {
			return err
		}
	} else if old.Status == acme.StatusValid &&
		authorization.Status != acme.StatusValid {
		if err := db.removePoPNameIndexWrite(tx, &old); err != nil {
			return err
		}
	}
	encoded, err := json.Marshal(authorization)
	if err != nil {
		return err
	}
	tx.Cmp(authzTable, []byte(authorization.ID), prior)
	tx.Set(authzTable, []byte(authorization.ID), encoded)
	return nil
}
