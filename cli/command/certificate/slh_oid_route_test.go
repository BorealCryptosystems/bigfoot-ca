// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"encoding/asn1"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHOIDRouteUsesExactRFC9909Profiles(t *testing.T) {
	for _, profile := range slhdsa.Profiles() {
		oid, err := profile.OID()
		if err != nil || !hasRFC9909OID(oid) {
			t.Fatalf("RFC 9909 profile %s not selected: %v", profile, err)
		}
	}
	for _, suffix := range []int{17, 18, 19, 32, 34, 47} {
		oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, suffix}
		if hasRFC9909OID(oid) {
			t.Fatalf("non-SLH OID %s selected as SLH", oid)
		}
	}
}
