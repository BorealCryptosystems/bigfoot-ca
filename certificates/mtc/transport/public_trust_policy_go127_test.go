// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestPublicTrustPolicyV2IsSeparateFromPrivateCRL(t *testing.T) {
	now := time.Now().UTC()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	rootDER, root, rootKey := testPKIXRoot(t, now)
	caID := []byte{0x81, 0xfd, 0x59, 1}
	issuerName, err := certificate.IssuerName(caID)
	if err != nil {
		t.Fatal(err)
	}
	minimumSerial := new(big.Int).Lsh(big.NewInt(1), 48)
	capability, err := asn1.Marshal(struct {
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Min       *big.Int
		Max       *big.Int
	}{
		Algorithm: struct{ OID asn1.ObjectIdentifier }{
			OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
		},
		Min: minimumSerial,
		Max: new(big.Int).Add(minimumSerial, big.NewInt(1023)),
	})
	if err != nil {
		t.Fatal(err)
	}
	prefix := "https://ca.example.test"
	urlDER, err := asn1.MarshalWithParams(prefix, "ia5")
	if err != nil {
		t.Fatal(err)
	}
	urlsDER, err := asn1.Marshal(asn1.RawValue{
		Class: 0, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: urlDER,
	})
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(101), RawSubject: issuerName,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		SubjectKeyId:          caID,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38},
				Critical: true, Value: capability},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2},
				Value: urlsDER},
		},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate,
		root, caKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	policy := PublicTrustPolicyV2{
		FormatVersion: 2, PolicyVersion: 1,
		ExpiresAt:       now.Add(time.Hour).Unix(),
		CAPrefixURL:     prefix,
		MirrorPrefixURL: "https://mirror.example.test/c2sp",
		CRLURL:          "https://ca.example.test/crl",
		Mode:            certificate.TrustPKIX, CAID: caID,
		MirrorID: []byte{0x81, 0xfd, 0x59, 2}, LogNumber: 1,
		CAPublic:     caKey.Public().(*mldsa.PublicKey).Bytes(),
		MirrorPublic: mirrorKey.Public().(*mldsa.PublicKey).Bytes(),
		Purpose:      x509.ExtKeyUsageServerAuth,
		MaxCRLBytes:  1 << 20, MaxCRLEntries: 1024,
		CACertificateDER: caDER,
		RootsDER:         [][]byte{rootDER}, TransportRootsDER: [][]byte{rootDER},
		MaxChainCertificates: 2, MaxChainBytes: 1 << 20,
		MaxNameWork: 1024, MaxPolicyWork: 1024,
		Limits: certificate.DefaultLimits(),
	}
	encoded, err := EncodePublicTrustPolicyV2(policy, now, 1<<20)
	if err != nil || bytes.Contains(encoded, []byte("CRLDER")) {
		t.Fatalf("public policy encoding: %v", err)
	}
	decoded, trust, err := DecodePublicTrustPolicyV2(encoded, now, 1<<20)
	if err != nil || decoded.PolicyVersion != 1 || len(trust.CRLDER) != 0 {
		t.Fatalf("public policy decoding: %v", err)
	}
	if _, _, err := DecodePublicTrustPolicyV2(encoded,
		time.Unix(policy.ExpiresAt, 0), 1<<20); err == nil {
		t.Fatal("public policy accepted at its expiration")
	}
	rootMirror := policy
	rootMirror.MirrorPrefixURL = "https://mirror.example.test"
	if _, err := EncodePublicTrustPolicyV2(rootMirror, now, 1<<20); err != nil {
		t.Fatalf("root mirror prefix rejected: %v", err)
	}
	for _, alias := range []string{
		"https://CA.example.test",
		"https://ca.example.test:443",
		"https://ca.example.test:",
		"https://ca.example.test.",
	} {
		variant := policy
		variant.MirrorPrefixURL = alias
		if _, err := EncodePublicTrustPolicyV2(variant, now, 1<<20); err == nil {
			t.Fatalf("noncanonical mirror alias %q accepted", alias)
		}
	}
	unknownVersion := policy
	unknownVersion.FormatVersion = 3
	unknownWire, err := json.Marshal(unknownVersion)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodePublicTrustPolicyV2(unknownWire, now, 1<<20); err == nil {
		t.Fatal("unknown public policy format accepted")
	}
	if _, err := DecodeTrustPolicy(encoded, now, 1<<20); err == nil {
		t.Fatal("public policy accepted by private decoder")
	}
	identity, err := certificate.TrustStateIdentity(trust)
	if err != nil || ValidatePublicTrustPolicyForIdentity(identity,
		1, 1<<20)(encoded) != nil {
		t.Fatalf("public policy identity: %v", err)
	}
	if ValidatePublicTrustPolicyForIdentity(identity, 2,
		1<<20)(encoded) == nil {
		t.Fatal("wrong policy version accepted")
	}
	invalidCapability, err := asn1.Marshal(struct {
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Min       *big.Int
		Max       *big.Int
	}{
		Algorithm: struct{ OID asn1.ObjectIdentifier }{
			OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
		},
		Min: big.NewInt(1), Max: big.NewInt(1024),
	})
	if err != nil {
		t.Fatal(err)
	}
	caTemplate.ExtraExtensions[0].Value = invalidCapability
	invalidCA, err := x509.CreateCertificate(rand.Reader, caTemplate,
		root, caKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	policy.CACertificateDER = invalidCA
	if _, err := EncodePublicTrustPolicyV2(policy, now, 1<<20); err == nil {
		t.Fatal("CA serial capability below 2^48 accepted")
	}
	policy.CACertificateDER = caDER
	policy.CAPrefixURL = "https://ca.example.test/other"
	if _, err := EncodePublicTrustPolicyV2(policy, now, 1<<20); err == nil {
		t.Fatal("CA URL absent from certificate extension accepted")
	}
	var extra map[string]any
	if err := json.Unmarshal(encoded, &extra); err != nil {
		t.Fatal(err)
	}
	extra["CRLDER"] = "AA=="
	malformed, err := json.Marshal(extra)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodePublicTrustPolicyV2(malformed, now,
		1<<20); err == nil {
		t.Fatal("private embedded CRL field accepted by public decoder")
	}
}

func TestTrustPolicyExpiryUsesExactInstant(t *testing.T) {
	expiresAt := int64(1_800_000_000)
	if !trustPolicyActiveAt(expiresAt,
		time.Unix(expiresAt, 0).Add(-time.Nanosecond)) {
		t.Fatal("trust policy rejected before expiration")
	}
	for _, now := range []time.Time{
		time.Unix(expiresAt, 0),
		time.Unix(expiresAt, 0).Add(time.Nanosecond),
	} {
		if trustPolicyActiveAt(expiresAt, now) {
			t.Fatal("expired trust policy accepted")
		}
	}
}
