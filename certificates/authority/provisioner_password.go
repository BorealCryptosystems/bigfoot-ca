//go:build !wasm

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import "github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"

func firstProvisionerPassword() ([]byte, error) {
	return ui.PromptPasswordGenerate("Please enter the password to encrypt your first provisioner, leave empty and we'll generate one")
}
