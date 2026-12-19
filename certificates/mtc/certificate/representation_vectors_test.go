// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestCertificateRepresentationWireVectors(t *testing.T) {
	// These fixed local vectors protect the MTC-09 wire layout. Both forms
	// contain exactly the same TBS and therefore represent one emission.
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	spki, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		NotBefore:   time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:    time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:    []string{"example.test"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, tbs, err := BuildEntry(template, spki,
		[]byte{0x81, 0xfd, 0x59, 0x01}, 1, 7, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	var inclusion merkle.Hash
	for i := range inclusion {
		inclusion[i] = byte(i)
	}
	cases := []struct {
		name      string
		proof     merkle.Proof
		proofHex  string
		derSHA256 string
	}{
		{
			name: "standalone",
			proof: merkle.Proof{
				Subtree:    merkle.Interval{Start: 0, End: 8},
				Inclusion:  []merkle.Hash{inclusion},
				Signatures: []merkle.Cosignature{{ID: []byte{1}, Signature: []byte{2, 3}}},
			},
			proofHex:  "00000000000000000000000000080020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000006010100020203",
			derSHA256: "7b092008d61c30fcee6971b285453867c340e5df8043a4ffda8ab6382aa41511",
		},
		{
			name: "landmark-relative",
			proof: merkle.Proof{
				Subtree:   merkle.Interval{Start: 4, End: 8},
				Inclusion: []merkle.Hash{inclusion},
			},
			proofHex:  "00000000000000040000000000080020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000000",
			derSHA256: "8d9182250f9a4ae4e75c820758c5d41931de94f942419da24da9805ed62f45a8",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proofWire, err := merkle.MarshalProof(tc.proof)
			if err != nil {
				t.Fatal(err)
			}
			der, err := Assemble(tbs, tc.proof, testLimits())
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := parse(der, testLimits())
			if err != nil || !bytes.Equal(parsed.TBS, tbs) {
				t.Fatalf("representation changed TBS: %v", err)
			}
			derHash := sha256.Sum256(der)
			if hex.EncodeToString(proofWire) != tc.proofHex ||
				hex.EncodeToString(derHash[:]) != tc.derSHA256 {
				t.Fatal("MTC representation wire vector changed")
			}
		})
	}
}
