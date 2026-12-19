// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestVersionReportsConfiguredClientAuthentication(t *testing.T) {
	for _, required := range []bool{false, true} {
		a := &Authority{config: &config.Config{RequireClientCertificate: required}}
		if got := a.Version().RequireClientAuthentication; got != required {
			t.Fatalf("configured mTLS %t, reported %t", required, got)
		}
	}
}
