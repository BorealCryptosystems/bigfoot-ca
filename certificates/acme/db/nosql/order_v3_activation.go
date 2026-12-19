// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import "errors"

// Open this gate only after every order writer and recovery path uses the v3
// transaction contract. Until then, initialization and startup fail closed.
const orderV3WritersIntegrated = true

var ErrOrderV3Unavailable = errors.New(
	"ACME order v3 is unavailable in this build")

// CheckOrderV3Available refuses publication of a schema that the
// current service binary cannot yet operate safely.
func CheckOrderV3Available() error {
	if !orderV3WritersIntegrated {
		return ErrOrderV3Unavailable
	}
	return nil
}
