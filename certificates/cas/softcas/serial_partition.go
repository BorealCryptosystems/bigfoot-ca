// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/serialpolicy"
)

// rejectReservedNativeSerial runs before any ordinary native signature. The
// reserved interval is available only to the dedicated SQL finalization path
// after its durable intent and owner capability have been checked.
func rejectReservedNativeSerial(template *x509.Certificate) error {
	if template == nil {
		return errors.New("native certificate template is absent")
	}
	if serialpolicy.ReservedClassicSQL(template.SerialNumber) {
		return errors.New("certificate serial is reserved for SQL finalization")
	}
	return nil
}
