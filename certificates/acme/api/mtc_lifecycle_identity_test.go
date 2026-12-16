// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/x509"
	"math/big"
	"testing"
)

func TestCanonicalMTCPreviousSharesIdentityAcrossEncodings(t *testing.T) {
	caID := []byte{0x81, 0xfd, 0x59, 0x01}
	serial := new(big.Int).SetUint64(1<<48 | 31)
	standalone := &x509.Certificate{
		Raw: []byte("standalone DER"), SerialNumber: serial,
	}
	relative := &x509.Certificate{
		Raw: []byte("landmark-relative DER"), SerialNumber: serial,
	}
	caName, origin, index, err := canonicalMTCPrevious(standalone, caID, 1)
	if err != nil || caName == "" || origin != caName+".0.1" || index != 31 {
		t.Fatalf("invalid canonical identity: %q %q %d %v",
			caName, origin, index, err)
	}
	otherCA, otherOrigin, otherIndex, err := canonicalMTCPrevious(
		relative, caID, 1)
	if err != nil || otherCA != caName || otherOrigin != origin ||
		otherIndex != index {
		t.Fatalf("two encodings gained separate identities: %v", err)
	}
	if _, _, _, err := canonicalMTCPrevious(relative, caID, 2); err == nil {
		t.Fatal("certificate from a different log accepted")
	}
	if _, _, _, err := canonicalMTCPrevious(&x509.Certificate{
		SerialNumber: new(big.Int).Lsh(big.NewInt(1), 64),
	}, caID, 1); err == nil {
		t.Fatal("oversized serial accepted")
	}
}
