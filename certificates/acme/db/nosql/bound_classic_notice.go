// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/smallstep/nosql"
)

// ReportBoundClassicRecovery reports pending local effects before listeners
// start, once per order in this scan. It never signs, abandons or publishes an
// order or record delivery. The registry check enforces current prohibitions.
// The scan has bounded pages, cancellable iteration and no whole-store list.
// Its caller must own the store and run before concurrent ACME writers.
func (db *DB) ReportBoundClassicRecovery(ctx context.Context, observer *authority.Authority) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if db == nil || ctx == nil || observer == nil || !observer.UsesIssuerRuntime() {
		return errors.New("bound local recovery reporting unavailable")
	}
	// This local reporter does not qualify shared SQL recovery. It must
	// neither register a SQL owner nor inspect local-only intent tables.
	if db.sqlShared {
		log.Print("ACME local recovery scan unavailable: shared SQL registry recovery is not qualified; pending-effect diagnostic skipped")
		return nil
	}
	if !validClassicLocalContext(db, ctx) {
		return errors.New("bound local recovery reporting unavailable")
	}
	if active, err := db.orderV3ActiveContext(ctx); err != nil {
		return fmt.Errorf("bound recovery schema unavailable: %w", err)
	} else if !active {
		return errors.New("bound recovery schema inactive")
	}
	var after []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		page, err := db.boundedPage(ctx, classicFinalizationTable, after, maxClassicSQLIntentRecordBytes)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		for _, entry := range page {
			if err := ctx.Err(); err != nil {
				return err
			}
			id := string(entry.Key)
			if !validAccountOrderID(id) {
				return errors.New("bound recovery order identifier invalid")
			}
			order, err := db.loadOrderV3(ctx, id)
			if err != nil {
				return err
			}
			if order.Assignment != nil && order.Status == acme.StatusProcessing && order.PoP == nil && order.MTC == nil {
				cause, err := db.boundClassicRecoveryCause(ctx, order, observer)
				if err != nil {
					return fmt.Errorf("bound recovery observation failed: %w", err)
				}
				logBoundRecovery(id, cause)
			}
			after = bytes.Clone(entry.Key)
		}
	}
}

func (db *DB) boundClassicRecoveryCause(ctx context.Context, order *dbOrder, observer *authority.Authority) (boundRecoveryCause, error) {
	intent, digest, err := db.GetClassicLocalFinalizationIntent(ctx, order.ID)
	if err != nil {
		return 0, err
	}
	startRaw, err := db.readClassicLocalStart(order.ID)
	if nosql.IsErrNotFound(err) {
		return boundNoDeparture, nil
	}
	if err != nil {
		return 0, err
	}
	var departure classicLocalStartRecord
	if json.Unmarshal(startRaw, &departure) != nil || departure.IntentDigest != digest {
		return 0, errors.New("bound recovery departure differs from intent")
	}
	account, err := db.GetAccount(ctx, order.AccountID)
	if err != nil {
		return 0, err
	}
	if account == nil || account.ID != order.AccountID || account.ProvisionerID != order.ProvisionerID {
		return 0, errors.New("bound recovery account identity differs")
	}
	if account.Status != acme.StatusValid {
		return boundInactiveAccount, nil
	}
	binding := authority.ACMEOrderBinding{
		Assignment: *intent.Assignment,
		OrderID:    order.ID, AccountID: order.AccountID, ProvisionerID: order.ProvisionerID,
		InitialPolicyDigest: sha256.Sum256(order.InitialPolicyJSON),
	}
	observed, err := observer.InspectACMEResult(ctx, binding, intent.CSR.RawDER(), intent.Serial, intent.IssuerFingerprint)
	if err != nil {
		if cause := boundObservationCause(err); cause != 0 {
			return cause, nil
		}
		return 0, err
	}
	if !observed.Before(order.ExpiresAt) {
		return boundLateResult, nil
	}
	return boundAwaitingPublication, nil
}
