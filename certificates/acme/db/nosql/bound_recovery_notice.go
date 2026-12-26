// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"log"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

type boundRecoveryCause uint8

const (
	boundNoDeparture boundRecoveryCause = iota + 1
	boundNoRegistryIntent
	boundUncertainEffect
	boundLateResult
	boundWithheldResult
	boundAwaitingPublication
	boundInactiveAccount
)

func (cause boundRecoveryCause) String() string {
	switch cause {
	case boundNoDeparture:
		return "reservation-without-departure"
	case boundNoRegistryIntent:
		return "departure-without-registry-intent"
	case boundUncertainEffect:
		return "effect-uncertain"
	case boundLateResult:
		return "result-late"
	case boundWithheldResult:
		return "delivery-withheld"
	case boundAwaitingPublication:
		return "result-awaiting-publication"
	case boundInactiveAccount:
		return "account-inactive"
	default:
		return "unclassified"
	}
}

func boundObservationCause(err error) boundRecoveryCause {
	switch {
	case errors.Is(err, authority.ErrACMEIntentUnobserved):
		return boundNoRegistryIntent
	case errors.Is(err, registry.ErrUncertain):
		return boundUncertainEffect
	case errors.Is(err, acme.ErrPoPResultLate):
		return boundLateResult
	case errors.Is(err, authority.ErrACMEResultWithheld):
		return boundWithheldResult
	default:
		return 0
	}
}

// Only a validated public order identifier and fixed vocabulary reach logs.
// No account, CSR, secret, provider response or private store error is logged.
func logBoundRecovery(orderID string, cause boundRecoveryCause) {
	if validAccountOrderID(orderID) && cause >= boundNoDeparture && cause <= boundInactiveAccount {
		log.Printf("ACME bound recovery order=%s cause=%s", orderID, cause)
	}
}

type boundSlotNotices struct {
	orderID string
	causes  uint16
}

// popMu owns this bounded cache. Repeated sweeps do not flood the journal.
// A new process may report the same durable condition again; this is not an
// exactly-once audit and stores no additional persistent data.
func (db *DB) reportBoundPoPRecovery(slot int, orderID string, cause boundRecoveryCause) {
	db.popMu.Lock()
	emit := db.rememberBoundPoPRecovery(slot, orderID, cause)
	db.popMu.Unlock()
	if emit {
		logBoundRecovery(orderID, cause)
	}
}

// The caller holds popMu. Logging itself never holds the admission mutex.
func (db *DB) rememberBoundPoPRecovery(slot int, orderID string, cause boundRecoveryCause) bool {
	if slot < 0 || slot >= db.popCapacity {
		return false
	}
	if cause == 0 {
		delete(db.popRecoveryNotices, slot)
		return false
	}
	if !validAccountOrderID(orderID) || cause < boundNoDeparture || cause > boundInactiveAccount {
		return false
	}
	if db.popRecoveryNotices == nil {
		db.popRecoveryNotices = make(map[int]boundSlotNotices)
	}
	previous := db.popRecoveryNotices[slot]
	if previous.orderID != orderID {
		previous = boundSlotNotices{orderID: orderID}
	}
	bit := uint16(1) << cause
	if previous.causes&bit == 0 {
		previous.causes |= bit
		db.popRecoveryNotices[slot] = previous
		return true
	}
	return false
}
