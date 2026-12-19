// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

// ACMEKeyChangeNotSentError identifies a failure before the signed key-change
// POST could reach the server. A caller may discard its unused candidate only
// after durably restoring the old key as the selected account key.
type ACMEKeyChangeNotSentError struct {
	cause error
}

func (*ACMEKeyChangeNotSentError) Error() string {
	return "ACME key-change request was not sent"
}

func (e *ACMEKeyChangeNotSentError) Unwrap() error {
	return e.cause
}

func keyChangeNotSent(err error) error {
	return &ACMEKeyChangeNotSentError{cause: err}
}
