// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package serialpolicy defines the disjoint serial interval used by classic
// SQL ACME finalization. The interval is independent of issuer algorithms.
package serialpolicy

import "math/big"

// ReservedClassicSQL reports membership in the positive interval
// [2^128, 2^129). A positive integer has exactly 129 bits in this interval.
func ReservedClassicSQL(serial *big.Int) bool {
	return serial != nil && serial.Sign() > 0 && serial.BitLen() == 129
}
