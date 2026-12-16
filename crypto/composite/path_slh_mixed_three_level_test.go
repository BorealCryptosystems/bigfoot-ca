// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHMixedThreeLevelClassicalIssuerAndCRL(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	intermediatePublic, intermediateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mixed SLH root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	rootDER, err := CreateSLHCertificateFromIssuer(rootTemplate, nil,
		rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	intermediateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "mixed Ed25519 intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	intermediateDER, err := CreateSLHCertificateFromIssuer(intermediateTemplate,
		rootDER, intermediatePublic, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := x509.ParseCertificate(intermediateDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "mixed Ed25519 leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate,
		intermediate, leafPublic, intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	options := ChainOptions{
		Time:            now,
		Purpose:         x509.ExtKeyUsageClientAuth,
		DERLimits:       limits,
		MaxCertificates: 4,
		MaxCRLs:         2,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	pathDER := [][]byte{intermediateDER, leafDER}
	path, err := VerifySLHChainWithoutRevocation(rootDER, pathDER, options)
	if err != nil || len(path) != 3 {
		t.Fatalf("mixed three-level chain refused: %v", err)
	}
	if !bytes.Equal(path[1].RawDER(), intermediateDER) ||
		!bytes.Equal(path[2].RawDER(), leafDER) {
		t.Fatal("mixed chain changed certificate DER")
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: now.Add(-time.Minute),
			NextUpdate: now.Add(time.Hour),
		}, intermediate, intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySLHChainWithLeafCRL(rootDER, pathDER, crlDER, options); err != nil {
		t.Fatalf("mixed intermediate CRL refused: %v", err)
	}
	badCRL := bytes.Clone(crlDER)
	badCRL[len(badCRL)-1] ^= 1
	if _, err := VerifySLHChainWithLeafCRL(rootDER, pathDER, badCRL, options); err == nil {
		t.Fatal("invalid mixed intermediate CRL accepted")
	}
	badLeaf := bytes.Clone(leafDER)
	badLeaf[len(badLeaf)-1] ^= 1
	if _, err := VerifySLHChainWithoutRevocation(rootDER,
		[][]byte{intermediateDER, badLeaf}, options); err == nil {
		t.Fatal("invalid mixed leaf signature accepted")
	}
	indirectSignerPublic, indirectSignerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	indirectSignerSKI := sha256.Sum256(indirectSignerPublic)
	indirectSignerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "mixed indirect signer"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageCRLSign,
		SubjectKeyId: indirectSignerSKI[:20],
	}
	indirectSignerDER, err := CreateSLHCertificateFromIssuer(
		indirectSignerTemplate, rootDER, indirectSignerPublic, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	indirectSigner, err := x509.ParseCertificate(indirectSignerDER)
	if err != nil {
		t.Fatal(err)
	}
	const indirectURI = "https://ca.example.invalid/indirect.crl"
	points, err := sequence(testCRLDistributionPoint(t,
		indirectURI, nil, indirectSigner.RawSubject))
	if err != nil {
		t.Fatal(err)
	}
	indirectLeafTemplate := *leafTemplate
	indirectLeafTemplate.SerialNumber = big.NewInt(5)
	indirectLeafTemplate.ExtraExtensions = []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{2, 5, 29, 31},
		Value: points,
	}}
	indirectLeafDER, err := x509.CreateCertificate(rand.Reader,
		&indirectLeafTemplate, intermediate, leafPublic, intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCRL, err := CreateSLHRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(2),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
	}, rootDER, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	indirectCRL, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number:     big.NewInt(3),
			ThisUpdate: now.Add(-time.Minute),
			NextUpdate: now.Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 28},
				Critical: true,
				Value:    testCRLIssuingPoint(t, indirectURI, nil, true),
			}},
		}, indirectSigner, indirectSignerKey)
	if err != nil {
		t.Fatal(err)
	}
	rootProof := RevocationSet{Proofs: []RevocationProof{
		DirectCRLProof{CompleteDER: rootCRL},
	}}
	baseNumber, err := asn1.Marshal(big.NewInt(1))
	if err != nil {
		t.Fatal(err)
	}
	deltaCRL, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number:     big.NewInt(4),
			ThisUpdate: now.Add(-30 * time.Second),
			NextUpdate: now.Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 27},
				Critical: true,
				Value:    baseNumber,
			}},
		}, intermediate, intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	deltaEvidence := []RevocationSet{
		rootProof,
		{Proofs: []RevocationProof{DirectCRLProof{
			CompleteDER: crlDER,
			DeltaDER:    deltaCRL,
		}}},
	}
	extendedOptions := options
	extendedOptions.MaxCRLs = 3
	if _, err := VerifySLHChainWithRevocation(rootDER, pathDER,
		deltaEvidence, extendedOptions); err != nil {
		t.Fatalf("three-level mixed delta CRL refused: %v", err)
	}
	badDelta := bytes.Clone(deltaCRL)
	badDelta[len(badDelta)-1] ^= 1
	deltaEvidence[1].Proofs[0] = DirectCRLProof{
		CompleteDER: crlDER,
		DeltaDER:    badDelta,
	}
	if _, err := VerifySLHChainWithRevocation(rootDER, pathDER,
		deltaEvidence, extendedOptions); err == nil {
		t.Fatal("altered three-level mixed delta CRL accepted")
	}
	const firstURI = "https://ca.example.invalid/mixed-reasons-1-6"
	const secondURI = "https://ca.example.invalid/mixed-reasons-7-8"
	firstReasons := []byte{1, 0x7e}
	secondReasons := []byte{7, 0x01, 0x80}
	partialPoints, err := sequence(
		testCRLDistributionPoint(t, firstURI, firstReasons, nil),
		testCRLDistributionPoint(t, secondURI, secondReasons, nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	partialLeafTemplate := *leafTemplate
	partialLeafTemplate.SerialNumber = big.NewInt(6)
	partialLeafTemplate.ExtraExtensions = []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{2, 5, 29, 31},
		Value: partialPoints,
	}}
	partialLeafDER, err := x509.CreateCertificate(rand.Reader,
		&partialLeafTemplate, intermediate, leafPublic, intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	makePartial := func(number int64, uri string, reasons []byte) []byte {
		t.Helper()
		crl, err := x509.CreateRevocationList(rand.Reader,
			&x509.RevocationList{
				Number:     big.NewInt(number),
				ThisUpdate: now.Add(-time.Minute),
				NextUpdate: now.Add(time.Hour),
				ExtraExtensions: []pkix.Extension{{
					Id:       asn1.ObjectIdentifier{2, 5, 29, 28},
					Critical: true,
					Value:    testCRLIssuingPoint(t, uri, reasons, false),
				}},
			}, intermediate, intermediateKey)
		if err != nil {
			t.Fatal(err)
		}
		return crl
	}
	partialEvidence := []RevocationSet{
		rootProof,
		{Proofs: []RevocationProof{
			DirectCRLProof{CompleteDER: makePartial(5, firstURI, firstReasons)},
			DirectCRLProof{CompleteDER: makePartial(6, secondURI, secondReasons)},
		}},
	}
	if _, err := VerifySLHChainWithRevocation(rootDER,
		[][]byte{intermediateDER, partialLeafDER},
		partialEvidence, extendedOptions); err != nil {
		t.Fatalf("three-level mixed partial CRL union refused: %v", err)
	}
	partialEvidence[1].Proofs = partialEvidence[1].Proofs[:1]
	if _, err := VerifySLHChainWithRevocation(rootDER,
		[][]byte{intermediateDER, partialLeafDER},
		partialEvidence, extendedOptions); err == nil {
		t.Fatal("incomplete three-level mixed partial reasons accepted")
	}
	evidence := []RevocationSet{
		rootProof,
		{Proofs: []RevocationProof{IndirectCRLProof{
			CompleteDER: indirectCRL,
			Signer: CRLSignerPath{
				Certificates: [][]byte{indirectSignerDER},
				Revocation:   []RevocationSet{rootProof},
			},
		}}},
	}
	indirectOptions := options
	indirectOptions.MaxCertificates = 5
	indirectOptions.MaxCRLs = 3
	if _, err := VerifySLHChainWithRevocation(rootDER,
		[][]byte{intermediateDER, indirectLeafDER}, evidence,
		indirectOptions); err != nil {
		t.Fatalf("indirect classical CRL signer signed by SLH refused: %v", err)
	}
	evidence[1].Proofs[0] = IndirectCRLProof{CompleteDER: indirectCRL}
	if _, err := VerifySLHChainWithRevocation(rootDER,
		[][]byte{intermediateDER, indirectLeafDER}, evidence,
		indirectOptions); err == nil {
		t.Fatal("indirect CRL without signer path accepted")
	}
}
