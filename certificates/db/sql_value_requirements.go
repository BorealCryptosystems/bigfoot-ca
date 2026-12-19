// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

// SQLValueRequirement is one stored-value bound that an offline initializer
// must establish physically before publishing the authority role. Table names
// and bounds come from the same declarations used by runtime preflight.
type SQLValueRequirement struct {
	Table         []byte
	RequiredBytes int
}
