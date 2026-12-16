// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestPathSLHSignedCertificatePreservesSignatureAndTypedKey(t *testing.T) {
	encoded, err := os.ReadFile("../slhx509/testdata/slh-dsa-sha2-128s-self.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public certificate fixture")
	}
	limits := DERLimits{
		MaxBytes:    len(block.Bytes),
		MaxDepth:    32,
		MaxElements: 10000,
	}
	certificate, err := parseSLHSignedCertificate(block.Bytes, limits)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := certificate.subjectKey.(*slhdsa.PublicKey)
	if !ok || key == nil || len(certificate.subjectSPKI) == 0 {
		t.Fatal("SLH subject key was not projected as a typed, non-nil key")
	}
	if err := certificate.verifySignature(key); err != nil {
		t.Fatalf("valid signed TBS refused: %v", err)
	}
	variant, err := parsePathSignedCertificate(block.Bytes, limits, true)
	if err != nil || !variant.hasSLH() || variant.composite != nil ||
		variant.verifySignature(variant) != nil {
		t.Fatalf("path variant refused valid SLH root: %v", err)
	}
	if view, err := readPathCertificate(variant, limits); err != nil || !view.isCA {
		t.Fatalf("shared path field reader refused SLH root: %v", err)
	}
	changedSignature := bytes.Clone(block.Bytes)
	changedSignature[len(changedSignature)-1] ^= 1
	changed, err := parseSLHSignedCertificate(changedSignature, limits)
	if err != nil {
		t.Fatalf("structural parse of altered signature: %v", err)
	}
	if err := changed.verifySignature(key); !errors.Is(err, ErrChain) {
		t.Fatalf("altered signature accepted: %v", err)
	}
	limits.MaxBytes--
	if _, err := parseSLHSignedCertificate(block.Bytes, limits); !errors.Is(err, ErrChain) {
		t.Fatalf("certificate beyond DER limit accepted: %v", err)
	}
	limits.MaxBytes += 2
	if _, err := parseSLHSignedCertificate(append(bytes.Clone(block.Bytes), 0), limits); !errors.Is(err, ErrChain) {
		t.Fatalf("trailing bytes accepted: %v", err)
	}
}

func TestPathSLHSignedCertificateWithClassicalSubject(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, subjectSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(100, 0),
		NotAfter:     time.Unix(100000, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	classicalDER, err := x509.CreateCertificate(rand.Reader, template, template,
		subjectKey, subjectSigner)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := parsePathSignedCertificate(classicalDER,
		DERLimits{MaxBytes: len(classicalDER), MaxDepth: 32, MaxElements: 10000}, true)
	if err != nil || classical.hasSLH() || classical.verifySignature(classical) != nil {
		t.Fatalf("classical variant changed: %v", err)
	}
	classicalEnvelope, err := splitSequence(classicalDER)
	if err != nil {
		t.Fatal(err)
	}
	tbsFields, err := splitSequence(classicalEnvelope[0].full)
	if err != nil {
		t.Fatal(err)
	}
	algorithmIndex := 1
	if tbsFields[0].tag == 0xa0 {
		algorithmIndex++
	}
	oid, err := profile.OID()
	if err != nil {
		t.Fatal(err)
	}
	algorithmDER, err := asn1.Marshal(struct{ Algorithm asn1.ObjectIdentifier }{oid})
	if err != nil {
		t.Fatal(err)
	}
	var tbsContent []byte
	for index, field := range tbsFields {
		if index == algorithmIndex {
			tbsContent = append(tbsContent, algorithmDER...)
		} else {
			tbsContent = append(tbsContent, field.full...)
		}
	}
	tbsDER := wrapDER(0x30, tbsContent)
	signature, err := issuerKey.SignMessage(rand.Reader, tbsDER)
	if err != nil {
		t.Fatal(err)
	}
	signatureDER, err := asn1.Marshal(asn1.BitString{
		Bytes:     signature,
		BitLength: 8 * len(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope := append(bytes.Clone(tbsDER), algorithmDER...)
	envelope = append(envelope, signatureDER...)
	slhDER := wrapDER(0x30, envelope)
	limits := DERLimits{MaxBytes: len(slhDER), MaxDepth: 32, MaxElements: 10000}
	parsed, err := parseSLHSignedCertificate(slhDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	if actual, ok := parsed.subjectKey.(ed25519.PublicKey); !ok || !bytes.Equal(actual, subjectKey) {
		t.Fatal("classical subject key changed during SLH signature parse")
	}
	if err := parsed.verifySignature(issuerKey.PublicKey()); err != nil {
		t.Fatalf("SLH signature over classical subject refused: %v", err)
	}
	if _, err := slhdsa.ParseSPKI(parsed.subjectSPKI); err == nil {
		t.Fatal("classical subject SPKI misclassified as SLH")
	}
	variant, err := parsePathSignedCertificate(slhDER, limits, true)
	if err != nil || !variant.hasSLH() || variant.composite != nil {
		t.Fatalf("mixed path variant refused: %v", err)
	}
	if variant.verifySignature(pathSignedCertificate{subjectKey: issuerKey.PublicKey()}) != nil {
		t.Fatal("mixed path signature refused with matching SLH issuer key")
	}
	if variant.verifySignature(variant) == nil {
		t.Fatal("classical subject key incorrectly verified SLH issuer signature")
	}
}
