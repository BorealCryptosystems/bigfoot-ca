// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestSignMTCProofV1BindsExactSubjectKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	self := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "MTC proof test"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, self, self,
		public, private)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"version":1}`)
	compact, err := SignMTCProofV1(payload, der, private, 4096, 1024)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySLHProofV1(compact, der, public, 4096, 1024)
	if err != nil || !bytes.Equal(verified, payload) {
		t.Fatalf("MTC proof did not verify: %v", err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignMTCProofV1(payload, der, other, 4096, 1024); err == nil {
		t.Fatal("MTC proof accepted a different subject key")
	}
	if _, err := SignMTCProofV1(payload, der, private,
		int64(len(compact)-1), 1024); err == nil {
		t.Fatal("MTC proof exceeded the requested limit")
	}
}
