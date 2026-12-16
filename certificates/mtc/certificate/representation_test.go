// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import "testing"

func TestParseRepresentationRejectsMalformedCertificate(t *testing.T) {
	form, err := ParseRepresentation([]byte{0x30, 0x00}, DefaultLimits())
	if err == nil || form != RepresentationUnknown {
		t.Fatalf("malformed MTC certificate classified: %v, %v", form, err)
	}
}
