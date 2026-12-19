// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mtc

import (
	"bytes"
	"encoding/asn1"
	"testing"
)

func TestCertificationAuthoritySHA256OID(t *testing.T) {
	encoded, err := asn1.Marshal(CertificationAuthoritySHA256OID())
	want := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26}
	if err != nil || !bytes.Equal(encoded, want) {
		t.Fatalf("MTC CA extension OID: %x, %v", encoded, err)
	}
	changed := CertificationAuthoritySHA256OID()
	changed[0] = 2
	if CertificationAuthoritySHA256OID()[0] != 1 {
		t.Fatal("consumer mutated the shared OID")
	}
}
