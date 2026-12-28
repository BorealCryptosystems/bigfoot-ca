// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package admin

// Unwrap exposes the existing cause to errors.Is and errors.As without
// changing the public problem fields, status, text or legacy Cause method.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
