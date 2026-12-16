// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func testLimits() Limits {
	return DefaultLimits()
}

func TestStandaloneWireRoundTrip(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames:    []string{"example.test"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	caID := []byte{0x81, 0xfd, 0x59, 0x01}
	entry, tbs, err := BuildEntry(template, spki, caID, 1, 7, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if expiry, err := EntryExpiry(entry); err != nil ||
		expiry != template.NotAfter.Unix() {
		t.Fatalf("entry expiry: %d, %v", expiry, err)
	}
	malformed, err := merkle.MarshalLogEntry(merkle.LogEntry{
		Type: 1, Data: []byte("not ASN.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EntryExpiry(malformed); err == nil {
		t.Fatal("malformed certificate entry received an expiry")
	}
	parsedEntry, err := merkle.ParseLogEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	parsedEntry.Data = append(parsedEntry.Data, 0x05, 0x00)
	trailingField, err := merkle.MarshalLogEntry(parsedEntry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EntryExpiry(trailingField); err == nil {
		t.Fatal("trailing ASN.1 field received an expiry")
	}
	if _, err := merkle.ParseLogEntry(entry); err != nil {
		t.Fatal(err)
	}
	proof := merkle.Proof{Subtree: merkle.Interval{Start: 7, End: 8}}
	der, err := Assemble(tbs, proof, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if !HasMTCProofAlgorithm(der) || HasMTCProofAlgorithm([]byte{0x30, 0x00}) {
		t.Fatal("MTC proof algorithm routing check failed")
	}
	classic := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	classicDER, err := x509.CreateCertificate(rand.Reader, classic, classic,
		public, private)
	if err != nil || HasMTCProofAlgorithm(classicDER) {
		t.Fatalf("classical certificate classified as MTC: %v", err)
	}
	got, err := parse(der, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(entry, got.Entry) || got.Index != 7 || got.LogNumber != 1 ||
		got.Certificate.DNSNames[0] != "example.test" {
		t.Fatalf("round trip differs: index %d, log %d", got.Index, got.LogNumber)
	}
	shifted := *template
	shifted.NotBefore = shifted.NotBefore.Add(time.Minute)
	shifted.NotAfter = shifted.NotAfter.Add(time.Minute)
	_, shiftedTBS, err := BuildEntry(&shifted, spki, caID, 1, 7, testLimits())
	if err != nil || !SameAuthorizedContent(tbs, shiftedTBS) {
		t.Fatalf("shifted validity rejected on retry: %v", err)
	}
	changedSAN := shifted
	changedSAN.DNSNames = []string{"other.test"}
	_, changedTBS, err := BuildEntry(&changedSAN, spki, caID, 1, 7,
		testLimits())
	if err != nil || SameAuthorizedContent(tbs, changedTBS) {
		t.Fatalf("changed SAN accepted on retry: %v", err)
	}
	changedLifetime := shifted
	changedLifetime.NotAfter = changedLifetime.NotAfter.Add(time.Minute)
	_, changedTBS, err = BuildEntry(&changedLifetime, spki, caID, 1, 7,
		testLimits())
	if err != nil || SameAuthorizedContent(tbs, changedTBS) {
		t.Fatalf("changed lifetime accepted on retry: %v", err)
	}
	der[len(der)-1] ^= 1
	if _, err := parse(der, testLimits()); err == nil {
		t.Fatal("corrupt proof accepted")
	}
}

func TestTrustAnchorIDRefusals(t *testing.T) {
	for _, id := range [][]byte{nil, {0}, {0x80, 1}, {0x81},
		{0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}} {
		if _, err := Name(id); err == nil {
			t.Fatalf("invalid ID %x accepted", id)
		}
	}
}

func TestStandaloneParserBounds(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"example.test"},
	}
	_, tbs, err := BuildEntry(template, spki, []byte{1}, 1, 0, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof := merkle.Proof{Subtree: merkle.Interval{Start: 0, End: 1},
		Extensions: []merkle.Extension{{Type: 1, Data: []byte{1, 2, 3}}}}
	der, err := Assemble(tbs, proof, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	for name, bound := range map[string]func(*Limits){
		"size":      func(l *Limits) { l.MaxCertificateBytes = len(der) - 1 },
		"depth":     func(l *Limits) { l.MaxASN1Depth = 1 },
		"elements":  func(l *Limits) { l.MaxASN1Elements = 1 },
		"extension": func(l *Limits) { l.MaxExtensionBytes = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			limits := testLimits()
			bound(&limits)
			if _, err := parse(der, limits); err == nil {
				t.Fatal("over-limit certificate accepted")
			}
		})
	}
	limits := testLimits()
	limits.MaxExtensionBytes = 2
	if _, err := Assemble(tbs, proof, limits); err == nil {
		t.Fatal("over-limit output accepted")
	}
	limits.MaxExtensionBytes = 7
	if exact, err := Assemble(tbs, proof, limits); err != nil {
		t.Fatalf("exact extension bound rejected: %v", err)
	} else if _, err := parse(exact, limits); err != nil {
		t.Fatalf("exact extension bound unreadable: %v", err)
	}
}

func TestStandaloneProofCollectionBounds(t *testing.T) {
	der, trust, _, _ := testSignedStandalone(t)
	parsed, err := parse(der, trust.Limits)
	if err != nil {
		t.Fatal(err)
	}
	encodedProof, err := merkle.MarshalProof(parsed.Proof)
	if err != nil {
		t.Fatal(err)
	}
	limits := trust.Limits
	limits.MaxProofBytes = len(encodedProof)
	if _, err := parse(der, limits); err != nil {
		t.Fatalf("exact proof bound rejected: %v", err)
	}
	limits.MaxProofBytes--
	if _, err := parse(der, limits); err == nil {
		t.Fatal("proof exceeding bound accepted")
	}
	limits = trust.Limits
	limits.MaxCosignatures = len(parsed.Proof.Signatures)
	if _, err := parse(der, limits); err != nil {
		t.Fatalf("exact cosignature bound rejected: %v", err)
	}
	limits.MaxCosignatures--
	if _, err := parse(der, limits); err == nil {
		t.Fatal("extra cosignature accepted")
	}
	proof := parsed.Proof
	proof.Extensions = []merkle.Extension{
		{Type: 1, Data: []byte{1}},
		{Type: 2, Data: []byte{2}},
	}
	extended, err := Assemble(parsed.TBS, proof, trust.Limits)
	if err != nil {
		t.Fatal(err)
	}
	limits = trust.Limits
	limits.MaxExtensions = len(proof.Extensions)
	if _, err := parse(extended, limits); err != nil {
		t.Fatalf("exact extension count rejected: %v", err)
	}
	limits.MaxExtensions--
	if _, err := parse(extended, limits); err == nil {
		t.Fatal("extra proof extension accepted")
	}
}
