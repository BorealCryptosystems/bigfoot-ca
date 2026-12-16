// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestVerifySLHChainForRenewalWithoutRevocation(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "renew root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rootDER, err := CreateSLHCertificateFromIssuer(rootTemplate,
		nil, rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "renew leaf"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4}},
	}, rootDER, leafKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	options := ChainOptions{
		Time: now, Purpose: x509.ExtKeyUsageAny, DERLimits: limits,
		MaxCertificates: 2, MaxCRLs: 1, MaxPolicyWork: 10000,
		MaxNameWork: 10000,
	}
	verified, err := VerifySLHChainForRenewalWithoutRevocation(rootDER,
		[][]byte{leafDER}, options)
	if err != nil || len(verified) != 2 || verified[1] == nil {
		t.Fatalf("purpose-neutral renewal path refused: %v", err)
	}
	if _, err := VerifySLHChainWithoutRevocation(rootDER,
		[][]byte{leafDER}, options); err == nil {
		t.Fatal("general authentication accepted purpose Any")
	}
	options.Purpose = x509.ExtKeyUsageServerAuth
	if _, err := VerifySLHChainForRenewalWithoutRevocation(rootDER,
		[][]byte{leafDER}, options); err == nil {
		t.Fatal("renewal path accepted an application purpose")
	}
	if _, err := VerifySLHChainWithoutRevocation(rootDER,
		[][]byte{leafDER}, options); err == nil {
		t.Fatal("server authentication accepted unknown-only EKU")
	}
	options.Purpose = x509.ExtKeyUsageAny
	changed := append([]byte(nil), leafDER...)
	changed[len(changed)-1] ^= 1
	if _, err := VerifySLHChainForRenewalWithoutRevocation(rootDER,
		[][]byte{changed}, options); err == nil {
		t.Fatal("renewal accepted an altered leaf signature")
	}
	otherKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	otherRoot, err := CreateSLHCertificateFromIssuer(rootTemplate,
		nil, otherKey.PublicKey(), otherKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySLHChainForRenewalWithoutRevocation(otherRoot,
		[][]byte{leafDER}, options); err == nil {
		t.Fatal("renewal accepted an unrelated trusted anchor")
	}
}
