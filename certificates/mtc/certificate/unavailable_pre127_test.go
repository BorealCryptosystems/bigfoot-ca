// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package certificate

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestStandaloneRefusesUnsupportedToolchain(t *testing.T) {
	if err := (Trust{}).Validate(); !errors.Is(err, ErrToolchainUnavailable) {
		t.Fatalf("trust validation: %v", err)
	}
	if _, _, err := BuildEntry(nil, nil, nil, 0, 0, DefaultLimits());
		!errors.Is(err, ErrToolchainUnavailable) {
		t.Fatalf("entry construction: %v", err)
	}
	if _, err := Assemble(nil, merkle.Proof{}, DefaultLimits());
		!errors.Is(err, ErrToolchainUnavailable) {
		t.Fatalf("certificate assembly: %v", err)
	}
}
