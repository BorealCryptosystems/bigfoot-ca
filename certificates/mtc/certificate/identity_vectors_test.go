// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestTrustAnchorIDDraft09Vectors(t *testing.T) {
	// Trust Anchor IDs -08 section 4 supplies the DER contents for 32473.1.
	// MTC -09 sections 5.2 and 8.2.1 allocate the log, landmark and group arcs.
	caID := []byte{0x81, 0xfd, 0x59, 0x01}
	if name, err := Name(caID); err != nil ||
		name != "oid/1.3.6.1.4.1.32473.1" {
		t.Fatalf("draft CA ID: %q, %v", name, err)
	}
	issuer, err := IssuerName(caID)
	wantIssuer := []byte{
		0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x08,
		0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03,
		0x0d, 0x04, 0x81, 0xfd, 0x59, 0x01,
	}
	if err != nil || !bytes.Equal(issuer, wantIssuer) {
		t.Fatalf("draft CA distinguished name: %x, %v", issuer, err)
	}
	if origin, err := LogOrigin(caID, 42); err != nil ||
		origin != "oid/1.3.6.1.4.1.32473.1.0.42" {
		t.Fatalf("MTC log origin: %q, %v", origin, err)
	}
	landmark, err := LandmarkTrustAnchorID(caID, 42, 7)
	wantLandmark := []byte{0x81, 0xfd, 0x59, 0x01, 0x01, 0x2a, 0x07}
	if err != nil || !bytes.Equal(landmark, wantLandmark) {
		t.Fatalf("landmark ID: %x, %v", landmark, err)
	}
	group, err := LandmarkGroupID(caID, 42, 7)
	wantGroup := []byte{0x81, 0xfd, 0x59, 0x01, 0x02, 0x2a, 0x07}
	if err != nil || !bytes.Equal(group, wantGroup) {
		t.Fatalf("landmark group ID: %x, %v", group, err)
	}
	if logNumber, landmarkNumber, ok := ParseLandmarkGroupID(caID, group); !ok ||
		logNumber != 42 || landmarkNumber != 7 {
		t.Fatalf("landmark group not decoded: %d, %d, %t",
			logNumber, landmarkNumber, ok)
	}
}

func TestBigfootDemoTrustAnchorIDs(t *testing.T) {
	// Trust Anchor IDs contain only the RELATIVE-OID contents after the PEN prefix.
	caID := []byte{0x84, 0x93, 0x74, 1, 2, 1, 1, 1}
	mirrorID := []byte{0x84, 0x93, 0x74, 1, 2, 1, 2, 1}
	if origin, err := LogOrigin(caID, 1); err != nil ||
		origin != "oid/1.3.6.1.4.1.68084.1.2.1.1.1.0.1" {
		t.Fatalf("demo log origin: %q, %v", origin, err)
	}
	landmark, err := LandmarkTrustAnchorID(caID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	group, err := LandmarkGroupID(caID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id       []byte
		relative string
		encoded  string
	}{
		{caID, "68084.1.2.1.1.1", "hJN0AQIBAQE="},
		{mirrorID, "68084.1.2.1.2.1", "hJN0AQIBAgE="},
		{landmark, "68084.1.2.1.1.1.1.1.1", "hJN0AQIBAQEBAQE="},
		{group, "68084.1.2.1.1.1.2.1.1", "hJN0AQIBAQECAQE="},
	} {
		if name, err := Name(tc.id); err != nil || name != "oid/1.3.6.1.4.1."+tc.relative {
			t.Fatalf("name for %s: %q, %v", tc.relative, name, err)
		}
		if got := base64.StdEncoding.EncodeToString(tc.id); got != tc.encoded {
			t.Fatalf("encoding for %s: got %q, want %q", tc.relative, got, tc.encoded)
		}
	}
	if _, _, ok := ParseLandmarkGroupID(mirrorID, group); ok {
		t.Fatal("accepted the CA landmark group under the mirror ID")
	}
}

func TestLandmarkGroupZeroIsNotAnIdentifier(t *testing.T) {
	caID := []byte{0x81, 0xfd, 0x59, 0x01}
	if _, err := LandmarkTrustAnchorID(caID, 1, 0); err == nil {
		t.Fatal("landmark zero allocated a trust anchor ID")
	}
	if _, err := LandmarkGroupID(caID, 1, 0); err == nil {
		t.Fatal("landmark group zero allocated")
	}
	if _, _, ok := ParseLandmarkGroupID(caID,
		[]byte{0x81, 0xfd, 0x59, 0x01, 0x02, 0x01, 0x00}); ok {
		t.Fatal("landmark group zero parsed")
	}
}
