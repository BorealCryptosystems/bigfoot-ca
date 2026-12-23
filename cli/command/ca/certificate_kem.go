// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"

func certificateKEMProfile(name string) (mlkem.Profile, bool) {
	p := mlkem.Profile(name)
	if p.Available() || p.IsComposite() {
		return p, true
	}
	return "", false
}
