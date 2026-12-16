// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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
// intent in one backend transaction. This store is qualified only where one
// active CA owns the bbolt or Badger database file. All order mutations in
// this adapter share orderMu, so the transaction cannot overwrite a
// concurrent in-process order transition after its initial read.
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
	if !time.Now().Before(expiresAt) {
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

	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	old, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if old.AccountID != accountID || old.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"account or provisioner does not own order")
	}
	if old.CertificateID != "" || old.Status != acme.StatusReady ||
		!time.Now().Before(old.ExpiresAt) {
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
	priorReplay, err := db.db.Get(mtcLifecycleReplayTable, replayKey[:])
	if err == nil {
		var stored mtcLifecycleReplay
		if json.Unmarshal(priorReplay, &stored) != nil ||
			stored.OrderID != orderID || stored.IntentHash != intentHash ||
			old.MTC == nil {
			return nil, acme.NewError(acme.ErrorUnauthorizedType,
				"MTC lifecycle proof identifier is already used")
		}
		return db.GetOrder(ctx, orderID)
	}
	if !nosql.IsErrNotFound(err) {
		return nil, err
	}
	tx := new(database.Tx)
	entries, err := db.db.List(mtcLifecycleReplayTable)
	if err != nil {
		return nil, err
	}
	active := 0
	now := time.Now().UTC()
	for _, entry := range entries {
		var previous mtcLifecycleReplay
		if entry == nil || len(entry.Key) != sha256.Size ||
			json.Unmarshal(entry.Value, &previous) != nil ||
			previous.OrderID == "" || previous.ExpiresAt.IsZero() {
			return nil, acme.NewErrorISE("MTC lifecycle replay state is corrupt")
		}
		if now.Before(previous.ExpiresAt) {
			active++
		} else {
			tx.Del(mtcLifecycleReplayTable, entry.Key)
		}
	}
	if active >= db.mtcLifecycleReplayLimit {
		const detail = "MTC lifecycle replay capacity is exhausted"
		problem := acme.NewErrorISE(detail)
		// This path follows order ownership checks. Expose the capacity
		// condition so the client can distinguish it from a transient fault.
		problem.Detail = detail
		return nil, problem
	}
	if old.MTC == nil {
		next := old.clone()
		next.MTC = &binding
		next.MTCLifecycle = &lifecycle
		encodedOrder, marshalErr := json.Marshal(next)
		if marshalErr != nil {
			return nil, marshalErr
		}
		tx.Set(orderTable, []byte(orderID), encodedOrder)
	}
	tx.Set(mtcLifecycleReplayTable, replayKey[:], encodedReplay)
	if err := db.db.Update(tx); err != nil {
		// The backend can report an error after a durable commit. Do not
		// retry the writes or issue a second intent until both records agree.
		latest, orderErr := db.getDBOrder(ctx, orderID)
		storedBytes, replayErr := db.db.Get(mtcLifecycleReplayTable,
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
