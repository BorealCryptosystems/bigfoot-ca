//go:build go1.27

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// Construct the same public order identity as ordinary finalization, while
// stopping before submission to exercise completion after an interrupted call.
func completionOrderBinding(t *testing.T, order *acme.Order, origin string, csr []byte) acme.MTCOrderBinding {
	t.Helper()
	csrHash := sha256.Sum256(csr)
	identity := struct {
		Domain        string    `json:"domain"`
		Origin        string    `json:"origin"`
		OrderID       string    `json:"orderID"`
		AccountID     string    `json:"accountID"`
		ProvisionerID string    `json:"provisionerID"`
		CSRHash       [32]byte  `json:"csrHash"`
		NotBefore     time.Time `json:"notBefore"`
		NotAfter      time.Time `json:"notAfter"`
	}{
		Domain: "bigfoot-ca/mtc/acme-order/v1", Origin: origin,
		OrderID: order.ID, AccountID: order.AccountID, ProvisionerID: order.ProvisionerID,
		CSRHash: csrHash, NotBefore: order.NotBefore, NotAfter: order.NotAfter,
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	return acme.MTCOrderBinding{Origin: origin, CSRHash: csrHash, RequestID: sha256.Sum256(encoded)}
}
