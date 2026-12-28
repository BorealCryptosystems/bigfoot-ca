// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
)

// This validates only the caller's intended reference, not the proof signature.
// The server authenticates the exact signed application bytes independently.
func slhRevocationReference(body []byte, limit int64) (string, error) {
	invalid := errors.New("SLH revocation request or issuance reference is invalid")
	if limit <= 0 || len(body) == 0 || int64(len(body)) > limit {
		return "", invalid
	}
	type application struct {
		IssuanceID *string `json:"issuanceId,omitempty"`
		Serial     string  `json:"serial,omitempty"`
		ReasonCode int     `json:"reasonCode"`
		Reason     string  `json:"reason"`
		Passive    bool    `json:"passive"`
	}
	var envelope struct {
		Version       int         `json:"version"`
		Proof         string      `json:"proof"`
		Certificate   string      `json:"certificate,omitempty"`
		Intermediates []string    `json:"intermediates"`
		Request       application `json:"request"`
	}
	if rajson.Decode(body, &envelope) != nil || envelope.Version != 1 || envelope.Proof == "" {
		return "", invalid
	}

	if !envelope.Request.Passive {
		return "", invalid
	}
	if envelope.Request.IssuanceID == nil {
		return "", nil
	}
	if !canonicalIssuanceID(*envelope.Request.IssuanceID) {
		return "", invalid
	}
	return *envelope.Request.IssuanceID, nil
}
