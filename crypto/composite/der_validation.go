// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

// ValidateDER checks canonical definite-length DER and enforces caller
// supplied byte, nesting, and element limits before semantic parsing.
func ValidateDER(input []byte, limits DERLimits) error {
	return validateDER(input, limits)
}
