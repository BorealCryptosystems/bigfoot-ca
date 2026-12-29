// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
)

func TestConfiguredMTCIssuerCapability(t *testing.T) {
	// Independently specified DER for log 1, eight entries: AlgorithmIdentifier
	// ML-DSA-44 with absent parameters, then inclusive serials 2^48..2^48+7.
	want, err := hex.DecodeString("301f300b0609608648016503040311020701000000000000020701000000000007")
	if err != nil {
		t.Fatal(err)
	}
	actual, err := EncodeMTCACapability(1, 8)
	if err != nil || !bytes.Equal(actual, want) {
		t.Fatalf("capability DER differs from independent vector: %x, %v", actual, err)
	}
	var decoded struct {
		Algorithm pkix.AlgorithmIdentifier
		Minimum   *big.Int
		Maximum   *big.Int
	}
	if rest, err := asn1.Unmarshal(actual, &decoded); err != nil ||
		len(rest) != 0 || decoded.Minimum.Cmp(new(big.Int).Lsh(big.NewInt(1), 48)) != 0 ||
		decoded.Maximum.Cmp(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 48), big.NewInt(7))) != 0 {
		t.Fatalf("standard ASN.1 decoder rejected capability: %v", err)
	}
	for _, tc := range []struct {
		name    string
		log     uint16
		entries uint64
		valid   bool
	}{
		{"first", 1, 1, true},
		{"full log", 1, 1<<48 - 1, true},
		{"last log", 65535, 1<<48 - 1, true},
		{"zero log", 0, 1, false},
		{"zero capacity", 1, 0, false},
		{"overflow capacity", 1, 1 << 48, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := EncodeMTCACapability(tc.log, tc.entries)
			if (err == nil) != tc.valid {
				t.Fatalf("encoding validity: %v", err)
			}
			if !tc.valid {
				return
			}
			minimum := new(big.Int).Lsh(new(big.Int).SetUint64(uint64(tc.log)), 48)
			maximum := new(big.Int).Add(new(big.Int).Set(minimum),
				new(big.Int).SetUint64(tc.entries-1))
			if !validMTCACapability(encoded, minimum) ||
				!validMTCACapability(encoded, maximum) ||
				validMTCACapability(encoded, new(big.Int).Sub(minimum, big.NewInt(1))) ||
				validMTCACapability(encoded, new(big.Int).Add(maximum, big.NewInt(1))) {
				t.Fatal("serial boundary mismatch")
			}
		})
	}
}

func TestValidateConfiguredMTCIssuer(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, rootPublic, rootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	public := caKey.Public().(*mldsa.PublicKey)
	caID := []byte{0x84, 0x93, 0x74, 1, 2, 1, 1, 1}
	name, err := IssuerName(caID)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := EncodeMTCACapability(1, 8)
	if err != nil {
		t.Fatal(err)
	}
	makeIssuer := func(value []byte, subject []byte,
		mutate func(*x509.Certificate),
	) []byte {
		t.Helper()
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			RawSubject:            subject,
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			ExtraExtensions: []pkix.Extension{{
				Id:       mtc.CertificationAuthoritySHA256OID(),
				Critical: true,
				Value:    value,
			}},
		}
		if mutate != nil {
			mutate(template)
		}
		der, err := x509.CreateCertificate(rand.Reader, template, root,
			public, rootPrivate)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	der := makeIssuer(capability, name, nil)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := ValidateConfiguredMTCIssuer(der, caID, public, 1, 8,
		roots, now); err != nil {
		t.Fatalf("valid issuer refused: %v", err)
	}
	rangeCapability, err := EncodeMTCACapabilityRange(1, 3, 8)
	if err != nil {
		t.Fatal(err)
	}
	rangeDER := makeIssuer(rangeCapability, name, nil)
	if _, err := ValidateConfiguredMTCIssuerRange(rangeDER, caID, public,
		1, 3, 8, roots, now); err != nil {
		t.Fatalf("valid multiple-log delegation refused: %v", err)
	}
	for _, tc := range []struct {
		name  string
		der   []byte
		first uint16
		last  uint16
	}{
		{"existing certificate cannot expand", der, 1, 3},
		{"wrong first log", rangeDER, 2, 3},
		{"wrong last log", rangeDER, 1, 2},
		{"extra log", rangeDER, 1, 4},
		{"zero first log", rangeDER, 0, 3},
		{"reversed range", rangeDER, 3, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateConfiguredMTCIssuerRange(tc.der, caID, public,
				tc.first, tc.last, 8, roots, now); !errors.Is(err, ErrCertificate) {
				t.Fatalf("mismatched delegation did not retain certificate error: %v", err)
			}
		})
	}
	if _, err := ValidateConfiguredMTCIssuer(rangeDER, caID, public, 1, 8,
		roots, now); !errors.Is(err, ErrCertificate) {
		t.Fatal("single-log validator silently accepted a wider delegation")
	}
	sameKeyRootDER, err := x509.CreateCertificate(rand.Reader,
		rootTemplate, rootTemplate, public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyRoot, err := x509.ParseCertificate(sameKeyRootDER)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyIssuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		RawSubject:            name,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{{
			Id:       mtc.CertificationAuthoritySHA256OID(),
			Critical: true,
			Value:    capability,
		}},
	}
	sameKeyIssuerDER, err := x509.CreateCertificate(rand.Reader,
		sameKeyIssuerTemplate, sameKeyRoot, public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyRoots := x509.NewCertPool()
	sameKeyRoots.AddCert(sameKeyRoot)
	sameKeyIssuer, err := x509.ParseCertificate(sameKeyIssuerDER)
	if err != nil {
		t.Fatal(err)
	}
	pathCandidate := *sameKeyIssuer
	pathCandidate.UnhandledCriticalExtensions = nil
	if _, err := pathCandidate.Verify(x509.VerifyOptions{
		Roots:       sameKeyRoots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("same-key fixture lacks a valid PKIX path: %v", err)
	}
	if _, err := ValidateConfiguredMTCIssuer(sameKeyIssuerDER, caID,
		public, 1, 8, sameKeyRoots, now); !errors.Is(err, ErrCertificate) {
		t.Fatalf("MTC CA signed by its checkpoint cosigner key did not retain certificate error: %v", err)
	}
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	wrongRoots := x509.NewCertPool()
	badCapability := append([]byte(nil), capability...)
	badCapability[len(badCapability)-1] ^= 1
	for _, tc := range []struct {
		name    string
		der     []byte
		id      []byte
		public  *mldsa.PublicKey
		log     uint16
		entries uint64
		roots   *x509.CertPool
	}{
		{"wrong ID", der, []byte{0x84, 0x93, 0x74, 1, 2, 1, 2, 1}, public, 1, 8, roots},
		{"wrong key", der, caID, otherKey.Public().(*mldsa.PublicKey), 1, 8, roots},
		{"wrong log", der, caID, public, 2, 8, roots},
		{"wrong capacity", der, caID, public, 1, 9, roots},
		{"wrong root", der, caID, public, 1, 8, wrongRoots},
		{"wrong capability range", makeIssuer(badCapability, name, nil), caID, public, 1, 8, roots},
		{"malformed capability", makeIssuer([]byte{0x30, 0}, name, nil), caID, public, 1, 8, roots},
		{"wrong subject", makeIssuer(capability, []byte{0x30, 0}, nil), caID, public, 1, 8, roots},
		{"missing cert sign", makeIssuer(capability, name, func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageCRLSign
		}), caID, public, 1, 8, roots},
		{"noncritical capability", makeIssuer(capability, name, func(c *x509.Certificate) {
			c.ExtraExtensions[0].Critical = false
		}), caID, public, 1, 8, roots},
		{"duplicate capability", makeIssuer(capability, name, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, c.ExtraExtensions[0])
		}), caID, public, 1, 8, roots},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateConfiguredMTCIssuer(tc.der, tc.id,
				tc.public, tc.log, tc.entries, tc.roots, now); err == nil {
				t.Fatal("invalid issuer accepted")
			}
		})
	}
	for _, checkTime := range []time.Time{
		now.Add(-2 * time.Hour), now.Add(2 * time.Hour),
	} {
		if _, err := ValidateConfiguredMTCIssuer(der, caID, public,
			1, 8, roots, checkTime); err == nil {
			t.Fatal("intermediate accepted outside its validity")
		}
	}
}
