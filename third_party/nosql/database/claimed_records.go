// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "context"

// MaxConditionalClaimSuffixBytes is the maximum existing correlation suffix
// stored by a qualified conditional-record driver. It is not a secret key.
const MaxConditionalClaimSuffixBytes = 16

// ClaimedRecords preserves each driver's existing conditional-record encoding
// and outcome observation. Claimed writes may append a correlation suffix;
// InsertObservedContext preserves its value verbatim. A non-nil error always
// refuses the operation, even if the returned boolean observes durable bytes.
// None of these methods repeats a write or opens another connection pool.
//
// Values are nonempty, bounded by MaxBoundedGetValueBytes including any suffix.
// Keys and tables follow ValidateRecord. Context cancellation is preserved;
// a driver's bounded readback may outlive a failed write solely to observe its
// result, never to retry it. GetObservedContext returns exact stored bytes.
type ClaimedRecords interface {
	ConditionalRecords
	ClaimValueSize(int) (int, error)
	InsertClaimedContext(context.Context, []byte, []byte, []byte) (bool, error)
	InsertObservedContext(context.Context, []byte, []byte, []byte) (bool, error)
	ReplaceClaimedContext(context.Context, []byte, []byte, []byte, []byte) (bool, error)
	GetObservedContext(context.Context, []byte, []byte, int) ([]byte, error)
}
