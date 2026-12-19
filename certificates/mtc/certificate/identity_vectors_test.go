// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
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

	// The selected deployment PEN 68084 is encoded in three base-128 octets.
	bigfootID := []byte{0x84, 0x93, 0x74, 0x01}
	if name, err := Name(bigfootID); err != nil ||
		name != "oid/1.3.6.1.4.1.68084.1" {
		t.Fatalf("Bigfoot CA ID: %q, %v", name, err)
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
