// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestTrustPolicyBindsCompleteTrust(t *testing.T) {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	trust := certificate.Trust{
		Mode:         certificate.TrustDirectKey,
		CAID:         []byte{0x81, 0xfd, 0x59, 1},
		MirrorID:     []byte{0x81, 0xfd, 0x59, 2},
		LogNumber:    1,
		CAPublic:     caKey.Public().(*mldsa.PublicKey),
		MirrorPublic: mirrorKey.Public().(*mldsa.PublicKey),
		Now:          now, Purpose: x509.ExtKeyUsageServerAuth,
		DNSName:    "example.test",
		Revocation: certificate.RevocationByPolicyNotRequired,
		Limits:     certificate.DefaultLimits(),
	}
	identity, err := certificate.TrustStateIdentity(trust)
	if err != nil {
		t.Fatal(err)
	}
	data, err := EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeTrustPolicy(data, now, 64<<10)
	if err != nil || decoded.DNSName != trust.DNSName ||
		decoded.Purpose != trust.Purpose || decoded.Roots != nil {
		t.Fatalf("direct-key roundtrip: %+v, %v", decoded, err)
	}
	if err := ValidateTrustPolicyForIdentity(identity, 64<<10)(data); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTrustPolicyForIdentity("other-log", 64<<10)(data); err == nil {
		t.Fatal("wrong trust-state identity accepted")
	}
	if _, err := DecodeTrustPolicy(append(bytes.Clone(data), ' '), now, 64<<10); err == nil {
		t.Fatal("noncanonical policy accepted")
	}
	unknownVersion := bytes.Replace(data, []byte(`"FormatVersion":1`),
		[]byte(`"FormatVersion":2`), 1)
	if bytes.Equal(unknownVersion, data) {
		t.Fatal("version field missing from encoded policy")
	}
	if _, err := DecodeTrustPolicy(unknownVersion, now, 64<<10); err == nil {
		t.Fatal("unknown private policy version accepted")
	}
	if _, _, err := DecodePublicTrustPolicyV2(data, now, 64<<10); err == nil {
		t.Fatal("private policy accepted by public decoder")
	}
	if _, err := DecodeTrustPolicy(bytes.Replace(data,
		[]byte(`"DNSName":"example.test"`),
		[]byte(`"DNSName":"example.test","DNSName":"other.test"`), 1),
		now, 64<<10); err == nil {
		t.Fatal("duplicate security field accepted")
	}

	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, rootPublic, rootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	trust.Mode = certificate.TrustPKIX
	trust.CACertificateDER = rootDER
	trust.Roots = x509.NewCertPool()
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	trust.Roots.AddCert(rootCert)
	trust.MaxChainCertificates = 2
	trust.MaxChainBytes = len(rootDER) * 2
	trust.MaxNameWork = 100
	trust.MaxPolicyWork = 100
	if _, err := EncodeTrustPolicy(trust, nil); err == nil {
		t.Fatal("PKIX trust without root DER accepted")
	}
	pkixData, err := EncodeTrustPolicy(trust, [][]byte{rootDER})
	if err != nil {
		t.Fatal(err)
	}
	pkixTrust, err := DecodeTrustPolicy(pkixData, now, 64<<10)
	if err != nil || pkixTrust.Roots == nil ||
		!pkixTrust.Roots.Equal(trust.Roots) {
		t.Fatalf("PKIX root roundtrip: %v", err)
	}
}

func TestTrustPolicyMalformedCorpus(t *testing.T) {
	caBytes := make([]byte, mldsa.MLDSA44PublicKeySize)
	mirrorBytes := make([]byte, mldsa.MLDSA44PublicKeySize)
	mirrorBytes[0] = 1
	caPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), caBytes)
	if err != nil {
		t.Fatal(err)
	}
	mirrorPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), mirrorBytes)
	if err != nil {
		t.Fatal(err)
	}
	trust := certificate.Trust{
		Mode:      certificate.TrustDirectKey,
		CAID:      []byte{0x81, 0xfd, 0x59, 1},
		MirrorID:  []byte{0x81, 0xfd, 0x59, 2},
		LogNumber: 1, CAPublic: caPublic,
		MirrorPublic: mirrorPublic,
		Now:          time.Now().UTC(), Purpose: x509.ExtKeyUsageServerAuth,
		Revocation: certificate.RevocationByPolicyNotRequired,
		Limits:     certificate.DefaultLimits(),
	}
	valid, err := EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		candidate := bytes.Clone(valid)
		index := (i * 7919) % len(candidate)
		candidate[index] ^= byte(i%255 + 1)
		_, _ = DecodeTrustPolicy(candidate, trust.Now, 64<<10)
	}
	if _, err := DecodeTrustPolicy(valid, trust.Now, len(valid)-1); err == nil {
		t.Fatal("policy above configured parser bound accepted")
	}
	deep := append(bytes.Repeat([]byte{'['}, 9), bytes.Repeat([]byte{']'}, 9)...)
	if _, err := parseTrustPolicy(deep, 64<<10); err == nil {
		t.Fatal("excessive JSON depth accepted")
	}
}

func FuzzParseTrustPolicy(f *testing.F) {
	f.Add([]byte(`{"FormatVersion":1}`))
	f.Add([]byte(`{"FormatVersion":1,"Mode":1,"CAID":"gf1ZAQ=="}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseTrustPolicy(data, 64<<10)
	})
}
