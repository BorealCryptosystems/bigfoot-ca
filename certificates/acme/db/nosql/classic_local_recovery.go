// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// GetClassicLocalFinalizationIntent reads the immutable processing intent.
// It grants no signing claim. A result may exist only in the registry; absence
// in the ACME journal never permits another invocation of the signer.
func (db *DB) GetClassicLocalFinalizationIntent(ctx context.Context, orderID string) (
	acme.ClassicLocalFinalizationIntent, [32]byte, error,
) {
	var empty acme.ClassicLocalFinalizationIntent
	var zero [32]byte
	if !validClassicLocalContext(db, ctx) || !validAccountOrderID(orderID) {
		return empty, zero, errors.New("local intent unavailable")
	}
	record, raw, err := db.readClassicLocalIntent(orderID)
	if err != nil {
		return empty, zero, err
	}
	order, err := db.loadOrderV3(ctx, orderID)
	if err != nil {
		return empty, zero, fmt.Errorf("local intent order lookup failed: %w", err)
	}
	if order == nil || order.AccountID != record.AccountID ||
		order.ProvisionerID != record.ProvisionerID ||
		!reflect.DeepEqual(order.Assignment, record.Assignment) ||
		(order.Status != acme.StatusProcessing && order.Status != acme.StatusValid) {
		return empty, zero, errors.New("local intent order differs")
	}
	csr, err := classicLocalCSR(record)
	if err != nil {
		return empty, zero, err
	}
	return acme.ClassicLocalFinalizationIntent{
		Assignment:          record.Assignment,
		CertificateDataJSON: bytes.Clone(record.CertificateDataJSON),
		OrderID:             record.OrderID,
		AccountID:           record.AccountID,
		ProvisionerID:       record.ProvisionerID,
		CSR:                 csr,
		IssuerFingerprint:   record.IssuerFingerprint,
		Serial:              record.Serial,
	}, sha256.Sum256(raw), nil
}
