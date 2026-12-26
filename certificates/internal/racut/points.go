// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package racut names the durable boundaries of an RA operation.
// Only instrumented test binaries can install request-local interruptions.
package racut

type Point string

const (
	Reserved  Point = "journal-reserved"
	Engaged   Point = "journal-engaged"
	Allocated Point = "registry-reserved"
	Committed Point = "before-dispatch"
	Signing   Point = "signer-error"
	Signed    Point = "signed-before-record"
	Issued    Point = "issued-before-journal"
	Revoking  Point = "before-revocation"
	Revoked   Point = "revoked-before-journal"
)
