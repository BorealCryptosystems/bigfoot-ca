// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// ClosePoP stops admission on this database handle. A signed finalizer may
// still record its exact DER, but no new order can be admitted or published
// until a successful reconciliation reopens the gate.
func (db *DB) ClosePoP() {
	if db == nil {
		return
	}
	db.popMu.Lock()
	db.popReady = false
	db.popMu.Unlock()
}

// ReconcilePoP scans the configured numeric slot range before the extension
// becomes available. A generation change during the scan discards the result;
// the final check under popMu prevents reopening on a stale view.
func (db *DB) ReconcilePoP(ctx context.Context, now time.Time) error {
	if db == nil || ctx == nil || ctx.Err() != nil || now.IsZero() {
		return errors.New("invalid ACME PoP reconciliation request")
	}
	db.popMu.Lock()
	if db.popPoisoned {
		db.popReady = false
		db.popMu.Unlock()
		return errors.New("ACME PoP requires repair after account deactivation")
	}
	capacity := db.popCapacity
	supported := db.popSupported
	startup := !db.popStarted
	db.popReady = false
	db.popMu.Unlock()
	if !supported || capacity <= 0 {
		return errors.New("ACME PoP storage is not configured")
	}
	maxScans := 3
	if db.sqlShared {
		maxScans = db.popSQLConflictRetries + 1
	}
	for attempt := 0; attempt < maxScans; attempt++ {
		expected, err := db.readPoPGeneration()
		if err != nil {
			return errors.New("ACME PoP generation is corrupt")
		}
		restart := false
		for slot := 0; slot < capacity; slot++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			db.popMu.Lock()
			if db.popPoisoned {
				db.popReady = false
				db.popMu.Unlock()
				return errors.New("ACME PoP requires repair after account deactivation")
			}
			if err := db.capturePoPSQLGeneration(); err != nil {
				db.popMu.Unlock()
				return err
			}
			current, readErr := db.readPoPGeneration()
			if readErr != nil || current != expected {
				db.clearPoPSQLGeneration()
				db.popMu.Unlock()
				restart = true
				break
			}
			err = db.reconcilePoPSlot(ctx, slot, now, startup)
			if err == nil {
				expected, err = db.readPoPGeneration()
			}
			db.clearPoPSQLGeneration()
			db.popMu.Unlock()
			if db.sqlShared && errors.Is(err, database.ErrCompareFailed) {
				restart = true
				break
			}
			if err != nil {
				return err
			}
		}
		if restart {
			continue
		}
		db.popMu.Lock()
		current, err := db.readPoPGeneration()
		if err == nil && current == expected && !db.popPoisoned {
			db.popReady = true
			db.popStarted = true
			db.popMu.Unlock()
			return nil
		}
		db.popMu.Unlock()
	}
	return errors.New("ACME PoP state changed during reconciliation")
}

// SweepPoP performs the same bounded-slot inspection while serving requests.
// Processing orders are left to their active finalizer; expired orders are
// invalidated. A caller owns the timer and must stop it before DB shutdown.
func (db *DB) SweepPoP(ctx context.Context, now time.Time) error {
	if db == nil {
		return errors.New("ACME PoP storage is unavailable")
	}
	db.popMu.Lock()
	capacity := db.popCapacity
	db.popMu.Unlock()
	return db.SweepPoPBatch(ctx, now, 0, capacity)
}

// SweepPoPBatch examines at most count slots. The caller advances the cursor
// between ticks; a full table scan is never required by one timer event.
func (db *DB) SweepPoPBatch(ctx context.Context, now time.Time,
	start, count int,
) error {
	if db == nil || ctx == nil || ctx.Err() != nil || now.IsZero() {
		return errors.New("invalid ACME PoP sweep request")
	}
	db.popMu.Lock()
	capacity := db.popCapacity
	ready := db.popReady
	poisoned := db.popPoisoned
	db.popMu.Unlock()
	if poisoned {
		return errors.New("ACME PoP requires repair after account deactivation")
	}
	if !ready || capacity <= 0 || start < 0 || start >= capacity ||
		count <= 0 || count > capacity {
		return errors.New("ACME PoP reconciliation is required")
	}
	for offset := 0; offset < count; offset++ {
		slot := (start + offset) % capacity
		if err := ctx.Err(); err != nil {
			return err
		}
		err := retryPoPSQLConflictError(ctx, db, func() error {
			db.popMu.Lock()
			defer db.popMu.Unlock()
			if db.popPoisoned {
				return errors.New("ACME PoP requires repair after account deactivation")
			}
			if err := db.capturePoPSQLGeneration(); err != nil {
				return err
			}
			defer db.clearPoPSQLGeneration()
			return db.reconcilePoPSlot(ctx, slot, now, false)
		})
		if err != nil {
			db.popMu.Lock()
			db.popReady = false
			db.popMu.Unlock()
			return err
		}
	}
	return nil
}

func (db *DB) reconcilePoPSlot(ctx context.Context, slot int,
	now time.Time, startup bool,
) error {
	ref, err := db.readPoPSlotContext(ctx, slot)
	if nosql.IsErrNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if ref.Version != 1 || ref.OrderID == "" ||
		ref.ChallengeID == "" || ref.ExpiresAt.IsZero() {
		return acme.NewErrorISE("ACME PoP active slot is corrupt")
	}
	order, err := db.getPoPDBOrder(ctx, ref.OrderID)
	if err != nil {
		return err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		!order.ExpiresAt.Equal(ref.ExpiresAt) {
		return acme.NewErrorISE("ACME PoP active slot has no matching order")
	}
	accountSlots, err := db.readPoPAccountSlotsContext(ctx, order.AccountID,
		db.popCapacity)
	if err != nil {
		return err
	}
	if !slices.Contains(accountSlots, popAccountRef{
		Slot: slot, OrderID: ref.OrderID,
		ChallengeID: ref.ChallengeID,
	}) {
		return acme.NewErrorISE("ACME PoP account index has no matching slot")
	}
	challenge, actualSlot, err := db.activePoPChallenge(ctx, order)
	if err != nil {
		return err
	}
	if actualSlot != slot || challenge.ID != ref.ChallengeID {
		return acme.NewErrorISE("ACME PoP active slot has no matching challenge")
	}
	account, err := db.getPoPDBAccount(ctx, order.AccountID)
	if err != nil {
		return acme.WrapErrorISE(err, "ACME PoP active account is unavailable")
	}
	if db.sqlShared {
		now, err = db.orderNow(ctx)
		if err != nil {
			return err
		}
	}
	if account.Status != acme.StatusValid &&
		account.Status != acme.StatusDeactivated {
		return acme.NewErrorISE("ACME PoP active account has invalid status")
	}
	// A deactivated account is a durable cleanup marker. Its old slots are
	// processed below without granting a new signing claim.
	if order.Status == acme.StatusPending ||
		order.Status == acme.StatusReady {
		if _, err := db.readPoPTraceContext(ctx, order.ID); !nosql.IsErrNotFound(err) {
			if err != nil {
				return err
			}
			return acme.NewErrorISE("ACME PoP unprocessed order carries an intent or unreadable trace")
		}
	}
	if order.Status == acme.StatusProcessing {
		trace, traceErr := db.readPoPTraceContext(ctx, order.ID)
		if nosql.IsErrNotFound(traceErr) {
			return acme.WrapErrorISE(traceErr, "ACME PoP processing order has no issuance trace")
		}
		if traceErr != nil {
			return traceErr
		}
		if !trace.matchesOrder(order) || trace.AccountID != order.AccountID ||
			trace.ProvisionerID != order.ProvisionerID || trace.Slot != slot {
			return acme.NewErrorISE("ACME PoP processing trace is corrupt")
		}
		if trace.Phase == popTraceEngaged ||
			trace.Phase == popTraceSigned ||
			trace.Phase == popTraceStored ||
			trace.Phase == popTraceIncident {
			if trace.Phase == popTraceIncident ||
				order.Assignment == nil && !now.Before(order.ExpiresAt) ||
				account.Status != acme.StatusValid ||
				!accountMatchesPoPProvisioner(account,
					order.ProvisionerID, order.PoP) {
				var guard *poPTimeGuard
				if db.sqlShared && !now.Before(order.ExpiresAt) &&
					trace.Phase != popTraceIncident &&
					account.Status == acme.StatusValid &&
					accountMatchesPoPProvisioner(account,
						order.ProvisionerID, order.PoP) {
					guard = &poPTimeGuard{deadline: order.ExpiresAt}
				}
				return db.incidentPoPOrderContext(ctx, order, challenge, slot, trace,
					guard)
			}
			return nil
		}
		if trace.Phase != popTraceReserved {
			return acme.NewErrorISE("ACME PoP trace phase is invalid")
		}
		// The old owner loses its claim atomically on expiration. SQL
		// owners on other processes are not observable through this handle.
		var guard *poPTimeGuard
		if account.Status == acme.StatusValid && accountMatchesPoPProvisioner(account, order.ProvisionerID, order.PoP) {
			if now.Before(order.ExpiresAt) && (db.poPFinalizerOwns(order.ID, trace.FinalizerID) || db.sqlShared) {
				return nil
			}
			if db.sqlShared {
				guard = &poPTimeGuard{deadline: order.ExpiresAt}
			}
		}
		nextOrder := order.clone()
		nextOrder.Status = acme.StatusInvalid
		nextOrder.Error = acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP finalizer ended before recording a signed certificate")
		return db.commitPoPTransitionWithGuardContext(ctx, slot, nil, nil,
			nextOrder, nil, true, order.ID, guard)
	}
	terminal := order.Status == acme.StatusValid ||
		order.Status == acme.StatusInvalid
	stale := !now.Before(order.ExpiresAt) &&
		(startup || order.Status != acme.StatusProcessing) ||
		account.Status != acme.StatusValid ||
		!accountMatchesPoPProvisioner(account, order.ProvisionerID, order.PoP)
	if !terminal && !stale && !(startup &&
		order.Status == acme.StatusProcessing) {
		if challenge.Status == acme.StatusPending &&
			len(challenge.PoPVerifier) != 32 ||
			challenge.Status == acme.StatusValid &&
				len(challenge.PoPVerifier) != 0 {
			return acme.NewErrorISE("ACME PoP verifier state is corrupt")
		}
		if order.Status == acme.StatusReady {
			ready, err := db.poPAuthorizationsReady(ctx, order, nil)
			if err != nil {
				return err
			}
			if !ready {
				return acme.NewErrorISE("ACME PoP ready order has incomplete authorizations")
			}
		}
		return nil
	}
	if terminal && len(challenge.PoPVerifier) == 0 {
		return db.commitPoPTransitionWithGuardContext(ctx, slot, nil, nil, nil, nil, true, "", nil)
	}
	nextOrder := order.clone()
	if !terminal {
		nextOrder.Status = acme.StatusInvalid
		nextOrder.Error = acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP order expired, account inactive, or processing interrupted")
	}
	nextChallenge := challenge.clone()
	nextChallenge.PoPVerifier = nil
	var nextAuthorization *dbAuthz
	if challenge.Status == acme.StatusPending {
		nextChallenge.Status = acme.StatusInvalid
		nextAuthorization, err = db.getPoPDBAuthz(ctx, challenge.PoPAuthzID)
		if err != nil {
			return err
		}
		nextAuthorization.Status = acme.StatusInvalid
	}
	var guard *poPTimeGuard
	if db.sqlShared && !now.Before(order.ExpiresAt) &&
		account.Status == acme.StatusValid &&
		accountMatchesPoPProvisioner(account,
			order.ProvisionerID, order.PoP) {
		guard = &poPTimeGuard{deadline: order.ExpiresAt}
	}
	return db.commitPoPTransitionWithGuardContext(ctx, slot, nextChallenge,
		nextAuthorization, nextOrder, nil, true, "", guard)
}
