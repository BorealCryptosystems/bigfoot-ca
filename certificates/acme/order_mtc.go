// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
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
	if len(csrDER) == 0 {
		return MTCOrderBinding{}, errors.New("invalid ACME MTC request identity")
	}
	return o.mtcBindingForHash(origin, sha256.Sum256(csrDER))
}

// MatchesMTCIssuance checks the durable order identity against the current
// log, including the original CSR hash and validity window. The temporary
// journal order reference may already have been retired after completion.
func (o *Order) MatchesMTCIssuance(origin string) bool {
	if o == nil || o.Status != StatusValid ||
		o.CertificateID != "mtc-"+o.ID || !o.MTC.Valid() {
		return false
	}
	expected, err := o.mtcBindingForHash(origin, o.MTC.CSRHash)
	if o.MTC.Origin == "" {
		// A fixed single-log record can omit the redundant origin field.
		// The request hash still includes the selected log's actual origin.
		expected.Origin = ""
	}
	return err == nil && expected == *o.MTC
}

func (o *Order) mtcBindingForHash(origin string, csrHash [32]byte) (MTCOrderBinding, error) {
	if o == nil || origin == "" || o.ID == "" || o.AccountID == "" ||
		o.ProvisionerID == "" || o.NotAfter.IsZero() || !o.NotAfter.After(o.NotBefore) {
		return MTCOrderBinding{}, errors.New("invalid ACME MTC request identity")
	}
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
		Origin:    origin,
		RequestID: sha256.Sum256(encoded),
		CSRHash:   csrHash,
	}, nil
}

// A known closed-journal refusal is still checked against the durable order
// and absence of append. Other failures retain their uncertain outcome.
func (o *Order) mtcSubmissionError(ctx context.Context, db DB, cause error, action string) error {
	if errors.Is(cause, ledger.ErrClosedJournal) {
		if err := o.UpdateStatus(ctx, db); err != nil {
			return WrapErrorISE(errors.Join(cause, err), "MTC order closure could not be recorded")
		}
		if o.Status == StatusInvalid && o.Error != nil {
			return o.Error
		}
	}
	return WrapErrorISE(cause, "error %s MTC order %s", action, o.ID)
}
