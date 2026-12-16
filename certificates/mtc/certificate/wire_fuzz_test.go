// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func FuzzStandaloneCertificateParser(f *testing.F) {
	public := ed25519.PublicKey(bytes.Repeat([]byte{1}, ed25519.PublicKeySize))
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		f.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	_, tbs, err := BuildEntry(&x509.Certificate{
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"example.test"},
	}, spki, []byte{1}, 1, 0, testLimits())
	if err != nil {
		f.Fatal(err)
	}
	der, err := Assemble(tbs, merkle.Proof{
		Subtree: merkle.Interval{Start: 0, End: 1},
	}, testLimits())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(der)
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x30, 0x03, 0x30, 0x01, 0xff})
	limits := testLimits()
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parse(data, limits)
	})
}
