// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"

func certificateKEMProfile(name string) (mlkem.Profile, bool) {
	switch mlkem.Profile(name) {
	case mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024:
		return mlkem.Profile(name), true
	default:
		return "", false
	}
}
