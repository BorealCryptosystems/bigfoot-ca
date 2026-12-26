// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"fmt"
	"time"
)

// InventoryObservationError locates an invalid or unknown reference without
// echoing supplied contents. Client and Observation are one-based positions;
// zero means the error applies to the document or retirement selection.
type InventoryObservationError struct {
	Code        string
	Client      int
	Observation int
	cause       error
}

func (e *InventoryObservationError) Error() string {
	return fmt.Sprintf("registry: inventory observation %s (client=%d observation=%d)", e.Code, e.Client, e.Observation)
}
func (e *InventoryObservationError) Unwrap() error { return e.cause }

func inventoryObservationError(code string, client, observation int, cause error) error {
	return &InventoryObservationError{Code: code, Client: client, Observation: observation, cause: cause}
}

// InventoryTimeStatus describes metadata at one instant, not validation of an
// operator trace. Unknown is used when the observed historical CRL is no
// longer the publication retained in the snapshot.
type InventoryTimeStatus string

const (
	InventoryTimeUnknown InventoryTimeStatus = "unknown"
	InventoryTimeWithin  InventoryTimeStatus = "within-validity"
	InventoryTimeBefore  InventoryTimeStatus = "not-yet-valid"
	InventoryTimeAfter   InventoryTimeStatus = "expired"
)

// InventoryCRLStatus separates current publication metadata from a historical
// observation. Unpublished or non-current observed DER has unknown validity.
type InventoryCRLStatus struct {
	Scope       Digest
	Fingerprint Digest
	AtReport    InventoryTimeStatus
}

type ObservedCRLStatus struct {
	DERCurrent    bool
	AtObservation InventoryTimeStatus
	AtReport      InventoryTimeStatus
}

func inventoryTime(at, from, until time.Time) InventoryTimeStatus {
	if from.IsZero() || until.IsZero() {
		return InventoryTimeUnknown
	}
	if at.Before(from) {
		return InventoryTimeBefore
	}
	if !at.Before(until) {
		return InventoryTimeAfter
	}
	return InventoryTimeWithin
}

func inventoryChainWithin(chain []InventoryCertificate, at time.Time) bool {
	for _, cert := range chain {
		// X.509 certificate validity includes its NotAfter endpoint.
		if at.Before(cert.NotBefore) || at.After(cert.NotAfter) {
			return false
		}
	}
	return len(chain) != 0
}
