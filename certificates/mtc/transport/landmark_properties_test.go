// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"encoding/pem"
	"testing"
)

func TestSingleLogLandmarkProperties(t *testing.T) {
	// caID 32473.100, log 8, landmark 42 from MTC-09 section 8.2.1.
	caID := []byte{0x81, 0xfd, 0x59, 100}
	standalone, err := StandaloneGroupPattern(caID)
	if err != nil {
		t.Fatal(err)
	}
	wantStandalone := []byte{
		0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59,
		100, 100, 2, 2, 0, 0x80, 0, 0x80,
	}
	if !bytes.Equal(standalone, wantStandalone) {
		t.Fatalf("standalone group pattern: %x", standalone)
	}
	encoded, err := LandmarkPropertiesPEM(caID, 8, 42)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || len(rest) != 0 {
		t.Fatal("invalid landmark properties PEM")
	}
	id, groups, err := DecodeCertificateProperties(block.Bytes)
	wantID := []byte{0x81, 0xfd, 0x59, 100, 1, 8, 42}
	wantGroup := []byte{
		0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59,
		100, 100, 2, 2, 8, 8, 42, 0x80,
	}
	if err != nil || !bytes.Equal(id, wantID) || len(groups) != 1 ||
		!bytes.Equal(groups[0], wantGroup) {
		t.Fatalf("landmark properties: %x, %x, %v", id, groups, err)
	}
	if _, err := LandmarkPropertiesPEM(caID, 0, 42); err == nil {
		t.Fatal("zero log number accepted")
	}
	if _, err := LandmarkPropertiesPEM(caID, 8, 0); err == nil {
		t.Fatal("zero landmark number accepted")
	}
	if _, err := LandmarkPropertiesPEM(bytes.Repeat([]byte{1}, 32), 8, 42); err == nil {
		t.Fatal("oversized derived anchor ID accepted")
	}
}
