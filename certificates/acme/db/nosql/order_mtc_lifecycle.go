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
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type mtcLifecycleReplay struct {
	OrderID    string    `json:"orderID"`
	IntentHash [32]byte  `json:"intentHash"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// ReserveMTCLifecycleOrder consumes a proof identifier and fixes the order
// intent in one backend transaction. Embedded stores use their exclusive file
// owner and orderMu; an enabled SQL store must have the authority's exclusive
// lease and validates expiry again under its transaction locks.
func (db *DB) ReserveMTCLifecycleOrder(ctx context.Context, orderID,
	accountID, provisionerID string, binding acme.MTCOrderBinding,
	lifecycle acme.MTCLifecycleBinding, jti string,
	expiresAt time.Time,
) (*acme.Order, error) {
	if db == nil || !db.mtcLifecycleSupported ||
		db.mtcLifecycleReplayLimit <= 0 || ctx == nil ||
		ctx.Err() != nil || orderID == "" || accountID == "" ||
		provisionerID == "" || !binding.Valid() || !lifecycle.Valid() ||
		lifecycle.CSRHash != binding.CSRHash {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"invalid MTC lifecycle reservation")
	}
	if db.sqlShared {
		if err := db.requireMTCSQLAuthorityFence(); err != nil {
			return nil, err
		}
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, err
	}
	if !now.Before(expiresAt) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"MTC lifecycle proof has expired")
	}
	decodedJTI, err := base64.RawURLEncoding.Strict().DecodeString(jti)
	if err != nil || len(decodedJTI) < 16 || len(decodedJTI) > 32 {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"invalid MTC lifecycle proof identifier")
	}
	identity, err := json.Marshal(struct {
		Domain        string                   `json:"domain"`
		OrderID       string                   `json:"orderID"`
		AccountID     string                   `json:"accountID"`
		ProvisionerID string                   `json:"provisionerID"`
		Binding       acme.MTCOrderBinding     `json:"binding"`
		Lifecycle     acme.MTCLifecycleBinding `json:"lifecycle"`
	}{
		Domain:        "bigfoot-ca/mtc-lifecycle-intent/v1",
		OrderID:       orderID,
		AccountID:     accountID,
		ProvisionerID: provisionerID,
		Binding:       binding,
		Lifecycle:     lifecycle,
	})
	if err != nil {
		return nil, err
	}
	intentHash := sha256.Sum256(identity)
	replayKey := sha256.Sum256([]byte("bigfoot-ca/mtc-lifecycle-jti/v1\x00" +
		lifecycle.CAIdentity + "\x00" + jti))
	replay := mtcLifecycleReplay{
		OrderID:    orderID,
		IntentHash: intentHash,
		ExpiresAt:  expiresAt,
	}
	encodedReplay, err := json.Marshal(replay)
	if err != nil {
		return nil, err
	}
	if len(encodedReplay) > maxMTCLifecycleReplayRecordBytes {
		return nil, acme.NewErrorISE("MTC lifecycle replay record exceeds stored size limit")
	}

	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	old, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if len(old.stateRaw) == 0 {
		return nil, acme.NewErrorISE("MTC lifecycle order requires v3 state")
	}
	now, err = db.orderNow(ctx)
	if err != nil {
		return nil, err
	}
	if !now.Before(expiresAt) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"MTC lifecycle proof has expired")
	}
	if old.AccountID != accountID || old.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"account or provisioner does not own order")
	}
	if old.CertificateID != "" || old.Status != acme.StatusReady ||
		!now.Before(old.ExpiresAt) {
		if old.MTC == nil || old.MTCLifecycle == nil ||
			*old.MTC != binding || *old.MTCLifecycle != lifecycle ||
			(old.Status != acme.StatusProcessing && old.Status != acme.StatusValid) {
			return nil, acme.NewError(acme.ErrorOrderNotReadyType,
				"order is not ready for MTC lifecycle issuance")
		}
	}
	if old.MTC != nil && (old.MTCLifecycle == nil ||
		*old.MTC != binding || *old.MTCLifecycle != lifecycle) ||
		old.MTC == nil && old.MTCLifecycle != nil {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"order is reserved for another MTC request")
	}
	priorReplay, err := db.getMTCLifecycleReplay(replayKey[:])
	if err == nil {
		var stored mtcLifecycleReplay
		if json.Unmarshal(priorReplay, &stored) != nil ||
			stored.OrderID != orderID || stored.IntentHash != intentHash ||
			old.MTC == nil {
			return nil, acme.NewError(acme.ErrorUnauthorizedType,
				"MTC lifecycle proof identifier is already used")
		}
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"reserved MTC lifecycle order requires reconciliation")
	}
	if !nosql.IsErrNotFound(err) {
		return nil, err
	}
	if old.MTC != nil {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"MTC lifecycle intent requires reconciliation")
	}
	active, err := db.countMTCLifecycleReplay(ctx, now, true)
	if err != nil {
		return nil, err
	}
	if active >= db.mtcLifecycleReplayLimit {
		const detail = "MTC lifecycle replay capacity is exhausted"
		problem := acme.NewErrorISE(detail)
		// This path follows order ownership checks. Expose the capacity
		// condition so the client can distinguish it from a transient fault.
		problem.Detail = detail
		return nil, problem
	}
	next := old.clone()
	next.MTC = &binding
	next.MTCLifecycle = &lifecycle
	next.Status = acme.StatusProcessing
	tx := new(database.Tx)
	if err := db.compareMTCFamilyReservation(ctx, tx, binding); err != nil {
		return nil, err
	}
	authorizationExpiry, err := db.compareOrderAuthorizationAtTx(tx,
		old, now)
	if err != nil {
		return nil, err
	}
	if err := db.transitionOrderV3Tx(tx, old, next); err != nil {
		return nil, err
	}
	tx.Cmp(mtcLifecycleReplayTable, replayKey[:], nil)
	tx.Set(mtcLifecycleReplayTable, replayKey[:], encodedReplay)
	if db.sqlShared {
		deadline := expiresAt
		for _, candidate := range []time.Time{old.ExpiresAt,
			authorizationExpiry} {
			if candidate.Before(deadline) {
				deadline = candidate
			}
		}
		tx.AssertBeforeServerTime(deadline)
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return nil, err
		}
	}
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return nil, acme.NewError(acme.ErrorOrderNotReadyType,
				"MTC lifecycle reservation expired")
		}
		if db.mtcFamily != nil {
			return nil, err
		}
		// The backend can report an error after a durable commit. Do not
		// retry the writes or issue a second intent until both records agree.
		latest, orderErr := db.getDBOrder(ctx, orderID)
		storedBytes, replayErr := db.getMTCLifecycleReplay(
			replayKey[:])
		var stored mtcLifecycleReplay
		if orderErr != nil || replayErr != nil ||
			json.Unmarshal(storedBytes, &stored) != nil ||
			latest.MTC == nil || latest.MTCLifecycle == nil ||
			*latest.MTC != binding || *latest.MTCLifecycle != lifecycle ||
			stored.OrderID != orderID || stored.IntentHash != intentHash {
			return nil, err
		}
	}
	return db.GetOrder(ctx, orderID)
}
