// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build bigfoot_ra_faults

package ca

import (
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestRoutedX5CCompositeInterruption(t *testing.T) {
	exerciseSLHSignInterruption(t, "", composite.MLDSA44Ed25519)
}

func TestRoutedX5CCompositeCLIInterruption(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseSLHSignInterruption(t, binary, composite.MLDSA44Ed25519)
}
