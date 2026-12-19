// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestARIIdentifierRoundTrip(t *testing.T) {
	for _, serial := range []int64{1, 127, 128, 256, 65535} {
		cert := &x509.Certificate{
			AuthorityKeyId: []byte{1, 2, 3},
			SerialNumber:   big.NewInt(serial),
		}
		id, err := ARIIdentifier(cert)
		if err != nil {
			t.Fatalf("serial %d: %v", serial, err)
		}
		aki, parsed, err := ParseARIIdentifier(id)
		if err != nil || string(aki) != string(cert.AuthorityKeyId) ||
			parsed.Cmp(cert.SerialNumber) != 0 {
			t.Fatalf("serial %d: round trip failed: %v", serial, err)
		}
	}
}

func TestParseARIIdentifierRejectsNoncanonicalInputs(t *testing.T) {
	aki := base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})
	for _, input := range []string{
		"", aki, aki + ".", ".AQ", aki + ".AQ==",
		aki + ".gA", aki + ".AAE", aki + ".AA",
		aki + ".AQ.extra", strings.Repeat("a", maxARIIdentifierLength+1),
	} {
		if _, _, err := ParseARIIdentifier(input); err == nil {
			t.Errorf("accepted noncanonical identifier %q", input)
		}
	}
	if _, err := ARIIdentifier(&x509.Certificate{SerialNumber: big.NewInt(1)}); err == nil {
		t.Fatal("accepted certificate without AKI")
	}
}

func TestSuggestedRenewalWindowDeterministicAndBounded(t *testing.T) {
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{NotBefore: start, NotAfter: start.Add(24 * time.Hour)}
	firstStart, firstEnd, err := SuggestedRenewalWindow(cert)
	if err != nil {
		t.Fatal(err)
	}
	secondStart, secondEnd, err := SuggestedRenewalWindow(cert)
	if err != nil || !firstStart.Equal(secondStart) || !firstEnd.Equal(secondEnd) ||
		!cert.NotBefore.Before(firstStart) || !firstStart.Before(firstEnd) ||
		!firstEnd.Before(cert.NotAfter) {
		t.Fatalf("invalid renewal window: %v, %v, %v", firstStart, firstEnd, err)
	}
	if _, _, err := SuggestedRenewalWindow(&x509.Certificate{}); err == nil {
		t.Fatal("accepted certificate without a validity interval")
	}
}
