// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
)

type mtcOrderIdentity struct {
	Domain        string    `json:"domain"`
	Origin        string    `json:"origin"`
	OrderID       string    `json:"orderID"`
	AccountID     string    `json:"accountID"`
	ProvisionerID string    `json:"provisionerID"`
	CSRHash       [32]byte  `json:"csrHash"`
	NotBefore     time.Time `json:"notBefore"`
	NotAfter      time.Time `json:"notAfter"`
}

// mtcBinding derives an idempotent journal request ID from the ACME order
// identity and exact CSR. It is not a credential and must remain internal.
func (o *Order) mtcBinding(origin string, csrDER []byte) (MTCOrderBinding, error) {
	if o == nil || origin == "" || o.ID == "" || o.AccountID == "" ||
		o.ProvisionerID == "" || len(csrDER) == 0 ||
		o.NotAfter.IsZero() || !o.NotAfter.After(o.NotBefore) {
		return MTCOrderBinding{}, errors.New("invalid ACME MTC request identity")
	}
	csrHash := sha256.Sum256(csrDER)
	identity := mtcOrderIdentity{
		Domain:        "bigfoot-ca/mtc/acme-order/v1",
		Origin:        origin,
		OrderID:       o.ID,
		AccountID:     o.AccountID,
		ProvisionerID: o.ProvisionerID,
		CSRHash:       csrHash,
		NotBefore:     o.NotBefore,
		NotAfter:      o.NotAfter,
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return MTCOrderBinding{}, err
	}
	return MTCOrderBinding{
		RequestID: sha256.Sum256(encoded),
		CSRHash:   csrHash,
	}, nil
}
