// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package racut names durable boundaries of issuance operations.
// Only instrumented test binaries can install request-local interruptions.
package racut

type Point string

const (
	PlanActivating  Point = "plan-before-activation"
	PlanCommitted   Point = "plan-committed-before-pin"
	PlanPinned      Point = "plan-pinned-before-response"
	Reserved        Point = "journal-reserved"
	Engaged         Point = "journal-engaged"
	Allocated       Point = "registry-reserved"
	Committed       Point = "before-dispatch"
	Signing         Point = "signer-error"
	Signed          Point = "signed-before-record"
	Issued          Point = "issued-before-journal"
	Revoking        Point = "before-revocation"
	Revoked         Point = "revoked-before-journal"
	NativeReserving Point = "native-before-reservation"
	CRLSigning      Point = "crl-before-signature"
	NativeAllocated Point = "native-registry-reserved"
	NativeSigning   Point = "native-before-signature"
	NativeSigned    Point = "native-after-signature"
	NativeIssued    Point = "native-issued-before-delivery"
)
