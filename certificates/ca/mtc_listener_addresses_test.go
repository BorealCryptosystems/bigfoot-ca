// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestInjectedMTCListenerCollision(t *testing.T) {
	cfg := &config.Config{
		Address: "127.0.0.1:9000", ACMEAddress: "127.0.0.1:9001",
		ACMEPublicURL: "https://ca.example.test:9001",
	}
	options := &mtcOptions{
		Distribution: &mtcDistributionOptions{address: "0.0.0.0:9001"},
	}
	if err := validateMTCOptionListenerAddresses(cfg, options); err == nil {
		t.Fatal("injected MTC distribution overlapped the ACME listener")
	}
	options.Distribution.address = "127.0.0.1:9002"
	if err := validateMTCOptionListenerAddresses(cfg, options); err != nil {
		t.Fatalf("separate MTC distribution refused: %v", err)
	}
}
