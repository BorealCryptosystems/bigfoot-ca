// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/google/uuid"
)

// Exercise the real server boundary after its successful issuance cycle and
// shutdown. The caller then reopens the original configuration, proving that
// a rejected replacement has not changed the durable authority identity.
func checkMTCAuthorityUUIDRestart(t *testing.T, loaded *config.Config, serverIdentity tls.Certificate) {
	t.Helper()
	t.Run("logical-authority-substitution", func(t *testing.T) {
		different := *loaded
		changedAuthority := *loaded.AuthorityConfig
		changedAuthority.AuthorityID = uuid.NewString()
		different.AuthorityConfig = &changedAuthority
		rejected, err := New(&different, WithTLSConfig(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverIdentity},
		}))
		if err == nil {
			if rejected != nil {
				if closeErr := rejected.Stop(); closeErr != nil {
					t.Error(closeErr)
				}
			}
			t.Fatal("substitution of the logical authority UUID was accepted")
		}
		if !strings.Contains(err.Error(), "differs from durable role") {
			t.Fatalf("logical identity substitution failed for another reason: %v", err)
		}
	})
}
