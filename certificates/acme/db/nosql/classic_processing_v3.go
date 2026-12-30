// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// CheckClassicProcessingV3 is a read-only proof that a processing classic
// order has a matching durable intent. The writer may already have published
// it since the caller read processing. Accept that terminal state only with
// the same intent; this check never grants signing permission or publishes it.
func (db *DB) CheckClassicProcessingV3(ctx context.Context,
	orderID, accountID string,
) error {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil ||
		!validAccountOrderID(orderID) ||
		!validAccountOrderID(accountID) {
		return errors.New("classic processing order is unavailable")
	}
	active, err := db.orderV3Active()
	if err != nil {
		return err
	}
	if !active {
		return acme.ErrNotFound
	}
	order, err := db.loadOrderV3(ctx, orderID)
	if err != nil {
		return fmt.Errorf("classic processing order lookup failed: %w", err)
	}
	if order == nil ||
		order.AccountID != accountID ||
		(order.Status != acme.StatusProcessing && order.Status != acme.StatusValid) ||
		order.MTC != nil || order.PoP != nil {
		return errors.New("classic processing order differs")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded classic intent read unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationTable,
		[]byte(orderID), maxClassicSQLIntentRecordBytes)
	if err != nil {
		return err
	}
	var header struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return errors.New("classic processing intent is invalid")
	}
	switch header.Version {
	case 1:
		if db.sqlShared && order.Assignment == nil {
			return errors.New("unbound local classic intent is on SQL")
		}
		intent, _, err := db.readClassicLocalIntent(orderID)
		if err != nil || intent.AccountID != accountID ||
			!reflect.DeepEqual(intent.Assignment, order.Assignment) ||
			intent.ProvisionerID != order.ProvisionerID {
			return errors.New("local classic intent differs from order")
		}
	case 2:
		if !db.sqlShared {
			return errors.New("SQL classic intent is on local store")
		}
		intent, _, err := db.readClassicSQLIntent(orderID)
		if err != nil || intent.AccountID != accountID ||
			intent.ProvisionerID != order.ProvisionerID {
			return errors.New("SQL classic intent differs from order")
		}
	case 3:
		intent, _, err := db.readClassicExternalIntent(orderID)
		if err != nil || intent.AccountID != accountID ||
			intent.ProvisionerID != order.ProvisionerID {
			return errors.New("external classic intent differs from order")
		}
	default:
		return errors.New("classic processing intent has unknown version")
	}
	return nil
}
