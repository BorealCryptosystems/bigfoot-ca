// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"errors"
	"time"
)

// ErrSLHReservationUncertain means the store may have committed the signing
// intent. The caller must reconcile by order and serial before another claim.
// Other reservation errors occur before a commit or after a confirmed abort.
var ErrSLHReservationUncertain = errors.New("SLH reservation outcome is uncertain")

// SLHFinalizationIntent is the exact, private signing input durably bound to
// one ACME order before any SLH signature is attempted. CSRDER is removed by
// the terminal transaction; it is never included in an ACME response.
type SLHFinalizationIntent struct {
	OrderID       string
	AccountID     string
	ProvisionerID string
	CSRDER        []byte
	CSRHash       [32]byte
	Serial        string
	NotBefore     time.Time
	NotAfter      time.Time
}
