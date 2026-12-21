// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestGenericOrderProfilePayload(t *testing.T) {
	identifiers := []acme.Identifier{{Type: acme.DNS, Value: "subscriber.example.test"}}
	withProfile, err := newGenericOrderPayload(identifiers, "", "mtcshortlived")
	if err != nil || !bytes.Contains(withProfile, []byte(`"profile":"mtcshortlived"`)) {
		t.Fatalf("explicit profile absent from newOrder: %s, %v", withProfile, err)
	}
	withoutProfile, err := newGenericOrderPayload(identifiers, "", "")
	if err != nil || bytes.Contains(withoutProfile, []byte(`"profile"`)) {
		t.Fatalf("default order gained profile: %s, %v", withoutProfile, err)
	}
	for _, invalid := range []string{"", "MTC", "classic\n", "a/b", string(bytes.Repeat([]byte{'a'}, 65))} {
		if validGenericCertificateProfile(invalid) {
			t.Fatalf("invalid profile accepted: %q", invalid)
		}
	}
	for _, valid := range []string{
		"mtcshortlived",
		"profile1",
		"tls-server-auth",
		"abc-xyz",
	} {
		if !validGenericCertificateProfile(valid) {
			t.Fatalf("valid ACME profile rejected: %q", valid)
		}
	}
}
