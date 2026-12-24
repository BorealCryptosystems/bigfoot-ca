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
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestVerifySLHChainWithoutRevocationRealSignatures(t *testing.T) {
	// DER timestamps have second precision. Signature computation must not
	// advance one part of this fixture relative to the verification time.
	now := time.Now().UTC().Truncate(time.Second)
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	_, stagingSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SLH test root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	stagingRootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, stagingSigner.Public(), stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	rootSPKI, err := slhdsa.MarshalSPKI(rootKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	rootDER := signSLHTestCertificate(t, stagingRootDER, rootSPKI, rootKey)
	leafPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "SLH signed leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	stagingLeafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate,
		rootTemplate, leafPublic, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	leafDER := signSLHTestCertificate(t, stagingLeafDER, nil, rootKey)
	maximum := len(rootDER)
	if len(leafDER) > maximum {
		maximum = len(leafDER)
	}
	options := ChainOptions{
		Time:            now,
		Purpose:         x509.ExtKeyUsageClientAuth,
		DERLimits:       DERLimits{MaxBytes: maximum, MaxDepth: 32, MaxElements: 10000},
		MaxCertificates: 3,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	path, err := VerifySLHChainWithoutRevocation(rootDER, [][]byte{leafDER}, options)
	if err != nil {
		t.Fatalf("valid SLH path refused: %v", err)
	}
	if len(path) != 2 || !bytes.Equal(path[1].RawDER(), leafDER) {
		t.Fatal("verified path omitted the leaf or changed its DER")
	}
	parsedIssuer, err := ParseSLHCertificate(rootDER, options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parsedLeaf, err := ParseSLHCertificate(leafDER, options.DERLimits)
	if err != nil || parsedLeaf.VerifySignature(parsedIssuer) != nil {
		t.Fatalf("parsed SLH certificate signature refused: %v", err)
	}
	directLimits := options.DERLimits
	directLimits.MaxBytes = len(rootDER) + len(leafDER)
	rootDirectTemplate := *rootTemplate
	rootDirectTemplate.SubjectKeyId = nil
	directRoot, err := CreateSLHCertificateFromIssuer(&rootDirectTemplate,
		nil, rootKey.PublicKey(), rootKey, directLimits)
	if err != nil {
		t.Fatalf("direct SLH root builder refused: %v", err)
	}
	directRootMetadata, err := x509.ParseCertificate(directRoot)
	if err != nil {
		t.Fatal(err)
	}
	expectedSKI := sha256.Sum256(rootKey.PublicKey().Bytes())
	if !bytes.Equal(directRootMetadata.SubjectKeyId, expectedSKI[:20]) {
		t.Fatal("SLH root SKI is not SHA-256 of the SPKI BIT STRING key bytes")
	}
	selfIssuedKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	selfIssuedTemplate := rootDirectTemplate
	selfIssuedTemplate.SerialNumber = big.NewInt(3)
	selfIssuedDER, err := CreateSLHCertificateFromIssuer(&selfIssuedTemplate,
		directRoot, selfIssuedKey.PublicKey(), rootKey, directLimits)
	if err != nil {
		t.Fatalf("self-issued SLH certificate refused: %v", err)
	}
	selfIssuedMetadata, err := x509.ParseCertificate(selfIssuedDER)
	if err != nil || !bytes.Equal(selfIssuedMetadata.AuthorityKeyId,
		directRootMetadata.SubjectKeyId) ||
		bytes.Equal(selfIssuedMetadata.SubjectKeyId,
			selfIssuedMetadata.AuthorityKeyId) {
		t.Fatalf("self-issued key identifiers are not bound to issuer: %v", err)
	}
	if _, err := CreateSLHCertificateFromIssuer(&rootDirectTemplate,
		nil, leafPublic, rootKey, directLimits); !errors.Is(err, ErrSLHIssuance) {
		t.Fatalf("self-signed root with unrelated subject key accepted: %v", err)
	}
	if _, err := CreateSLHCertificateFromIssuer(&rootDirectTemplate,
		[]byte{}, rootKey.PublicKey(), rootKey, directLimits); !errors.Is(err, ErrSLHIssuance) {
		t.Fatalf("empty non-nil issuer converted into root creation: %v", err)
	}
	rootWithoutSigningUsage := rootDirectTemplate
	rootWithoutSigningUsage.KeyUsage = 0
	if _, err := CreateSLHCertificateFromIssuer(&rootWithoutSigningUsage,
		nil, rootKey.PublicKey(), rootKey, directLimits); !errors.Is(err, ErrSLHIssuance) {
		t.Fatalf("SLH root without keyCertSign issued: %v", err)
	}
	directLeaf, err := CreateSLHCertificateFromIssuer(leafTemplate,
		directRoot, leafPublic, rootKey, directLimits)
	if err != nil {
		t.Fatalf("direct SLH certificate builder refused valid issuer: %v", err)
	}
	directOptions := options
	directOptions.DERLimits = directLimits
	directOptions.Purpose = x509.ExtKeyUsageAny
	issuerPath, err := VerifySLHIssuerChain(directRoot, nil, directOptions)
	if err != nil || len(issuerPath) != 1 {
		t.Fatalf("self-signed SLH root issuer refused: %v", err)
	}
	if _, err := VerifySLHIssuerChain(directRoot,
		[][]byte{selfIssuedDER}, directOptions); err != nil {
		t.Fatalf("self-issued SLH key transition refused: %v", err)
	}
	if _, err := VerifySLHIssuerChain(directRoot,
		[][]byte{directLeaf}, directOptions); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("end entity accepted as SLH CA issuer: %v", err)
	}
	directOptions.Purpose = x509.ExtKeyUsageClientAuth
	if _, err := VerifySLHChainWithoutRevocation(directRoot,
		[][]byte{directLeaf}, directOptions); err != nil {
		t.Fatalf("directly built SLH certificate failed path verification: %v", err)
	}
	wrongIssuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateSLHCertificateFromIssuer(leafTemplate,
		rootDER, leafPublic, wrongIssuerKey, directLimits); !errors.Is(err, ErrSLHIssuance) {
		t.Fatalf("unbound SLH signer accepted: %v", err)
	}
	invalidPQCSubject := *leafTemplate
	invalidPQCSubject.KeyUsage = x509.KeyUsageCertSign
	if _, err := CreateSLHCertificateFromIssuer(&invalidPQCSubject,
		rootDER, rootKey.PublicKey(), rootKey, directLimits); !errors.Is(err, ErrSLHIssuance) {
		t.Fatalf("non-CA PQC subject with keyCertSign issued: %v", err)
	}
	rootMetadata, err := path[0].StepCAMetadata()
	if err != nil || rootMetadata.PublicKey == nil {
		t.Fatalf("SLH root key projection failed: %v", err)
	}
	leafMetadata, err := path[1].StepCAMetadata()
	if err != nil || leafMetadata.PublicKey == nil {
		t.Fatalf("classical leaf key projection failed: %v", err)
	}
	stagingRoot, err := x509.ParseCertificate(stagingRootDER)
	if err != nil {
		t.Fatal(err)
	}
	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
	}
	stagingCRL, err := x509.CreateRevocationList(rand.Reader,
		crlTemplate, stagingRoot, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	crlDER := signSLHTestCRL(t, stagingCRL, rootKey)
	directCRLLimits := options.DERLimits
	directCRLLimits.MaxBytes = len(rootDER) + len(crlDER)
	directCRL, err := CreateSLHRevocationListFromIssuer(crlTemplate,
		rootDER, rootKey, directCRLLimits)
	if err != nil {
		t.Fatalf("direct SLH CRL builder refused valid issuer: %v", err)
	}
	directCRLOptions := options
	directCRLOptions.DERLimits = directCRLLimits
	if _, err := VerifySLHChainWithLeafCRL(rootDER,
		[][]byte{leafDER}, directCRL, directCRLOptions); err != nil {
		t.Fatalf("directly built SLH CRL failed verification: %v", err)
	}
	if _, err := CreateSLHRevocationListFromIssuer(crlTemplate,
		rootDER, wrongIssuerKey, directCRLLimits); !errors.Is(err, ErrSLHIssuance) {
		t.Fatalf("unbound CRL signer accepted: %v", err)
	}
	if len(crlDER) > options.DERLimits.MaxBytes {
		options.DERLimits.MaxBytes = len(crlDER)
	}
	if _, err := VerifySLHChainWithLeafCRL(rootDER, [][]byte{leafDER}, crlDER, options); err != nil {
		t.Fatalf("valid SLH direct CRL refused: %v", err)
	}
	proof := []RevocationSet{{Proofs: []RevocationProof{
		DirectCRLProof{CompleteDER: crlDER},
	}}}
	if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{leafDER}, proof, options); err != nil {
		t.Fatalf("complete SLH revocation proof refused: %v", err)
	}
	alteredCRL := bytes.Clone(crlDER)
	alteredCRL[len(alteredCRL)-1] ^= 1
	if _, err := VerifySLHChainWithLeafCRL(rootDER, [][]byte{leafDER}, alteredCRL, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("altered SLH CRL accepted: %v", err)
	}
	crlTemplate.Number = big.NewInt(2)
	crlTemplate.RevokedCertificateEntries = []x509.RevocationListEntry{{
		SerialNumber:   big.NewInt(2),
		RevocationTime: now.Add(-30 * time.Minute),
	}}
	stagingRevokedCRL, err := x509.CreateRevocationList(rand.Reader,
		crlTemplate, stagingRoot, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	revokedCRL := signSLHTestCRL(t, stagingRevokedCRL, rootKey)
	if len(revokedCRL) > options.DERLimits.MaxBytes {
		options.DERLimits.MaxBytes = len(revokedCRL)
	}
	if _, err := VerifySLHChainWithLeafCRL(rootDER, [][]byte{leafDER}, revokedCRL, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("revoked leaf accepted: %v", err)
	}
	proof[0].Proofs[0] = DirectCRLProof{CompleteDER: revokedCRL}
	if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{leafDER}, proof, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("revoked leaf accepted by complete evidence: %v", err)
	}
	baseTemplate := &x509.RevocationList{
		Number:     big.NewInt(9),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber:   big.NewInt(2),
			RevocationTime: now.Add(-time.Hour),
			ReasonCode:     6,
		}},
	}
	baseStaging, err := x509.CreateRevocationList(rand.Reader,
		baseTemplate, stagingRoot, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	baseCRL := signSLHTestCRL(t, baseStaging, rootKey)
	baseNumber, err := asn1.Marshal(big.NewInt(9))
	if err != nil {
		t.Fatal(err)
	}
	deltaTemplate := &x509.RevocationList{
		Number:     big.NewInt(10),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 27},
			Critical: true,
			Value:    baseNumber,
		}},
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber:   big.NewInt(2),
			RevocationTime: now.Add(-time.Minute),
			ReasonCode:     8,
		}},
	}
	deltaStaging, err := x509.CreateRevocationList(rand.Reader,
		deltaTemplate, stagingRoot, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	deltaCRL := signSLHTestCRL(t, deltaStaging, rootKey)
	options.MaxCRLs = 2
	options.DERLimits.MaxBytes = len(rootDER) + len(baseCRL) + len(deltaCRL)
	proof[0].Proofs[0] = DirectCRLProof{CompleteDER: baseCRL, DeltaDER: deltaCRL}
	if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{leafDER}, proof, options); err != nil {
		t.Fatalf("SLH delta hold release refused: %v", err)
	}
	for _, tc := range []struct {
		name                   string
		thisUpdate, nextUpdate time.Time
		number                 int64
	}{
		{"future", now.Add(time.Minute), now.Add(time.Hour), 10},
		{"expired", now.Add(-2 * time.Minute), now.Add(-time.Minute), 10},
		{"non-increasing", now.Add(-time.Minute), now.Add(time.Hour), 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := *deltaTemplate
			invalid.ThisUpdate, invalid.NextUpdate = tc.thisUpdate, tc.nextUpdate
			invalid.Number = big.NewInt(tc.number)
			invalid.RevokedCertificateEntries = append([]x509.RevocationListEntry(nil), deltaTemplate.RevokedCertificateEntries...)
			invalid.RevokedCertificateEntries[0].RevocationTime = tc.thisUpdate
			der, err := x509.CreateRevocationList(rand.Reader, &invalid, stagingRoot, stagingSigner)
			if err != nil {
				t.Fatal(err)
			}
			signed := signSLHTestCRL(t, der, rootKey)
			proof[0].Proofs[0] = DirectCRLProof{CompleteDER: baseCRL, DeltaDER: signed}
			if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{leafDER}, proof, options); !errors.Is(err, ErrSLHPath) {
				t.Fatalf("invalid delta accepted: %v", err)
			}
		})
	}
	proof[0].Proofs[0] = DirectCRLProof{CompleteDER: baseCRL}
	if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{leafDER}, proof, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("SLH base without release accepted: %v", err)
	}
	rootTemplate.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	leafTemplate.KeyUsage = x509.KeyUsageDigitalSignature
	const firstURI = "https://ca.example.test/slh-reasons-1-6"
	const secondURI = "https://ca.example.test/slh-reasons-7-8"
	firstReasons := []byte{1, 0x7e}
	secondReasons := []byte{7, 0x01, 0x80}
	points, err := sequence(
		testCRLDistributionPoint(t, firstURI, firstReasons, nil),
		testCRLDistributionPoint(t, secondURI, secondReasons, nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate.ExtraExtensions = []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{2, 5, 29, 31},
		Value: points,
	}}
	partialLeafStaging, err := x509.CreateCertificate(rand.Reader,
		leafTemplate, rootTemplate, leafPublic, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	partialLeaf := signSLHTestCertificate(t, partialLeafStaging, nil, rootKey)
	makePartial := func(number int64, uri string, reasons []byte) []byte {
		t.Helper()
		staging, err := x509.CreateRevocationList(rand.Reader,
			&x509.RevocationList{
				Number:     big.NewInt(number),
				ThisUpdate: now.Add(-time.Minute),
				NextUpdate: now.Add(time.Hour),
				ExtraExtensions: []pkix.Extension{{
					Id:       asn1.ObjectIdentifier{2, 5, 29, 28},
					Critical: true,
					Value:    testCRLIssuingPoint(t, uri, reasons, false),
				}},
			}, stagingRoot, stagingSigner)
		if err != nil {
			t.Fatal(err)
		}
		return signSLHTestCRL(t, staging, rootKey)
	}
	firstCRL := makePartial(11, firstURI, firstReasons)
	secondCRL := makePartial(12, secondURI, secondReasons)
	options.DERLimits.MaxBytes = len(rootDER) + len(partialLeaf) + len(firstCRL) + len(secondCRL)
	proof[0].Proofs = []RevocationProof{
		DirectCRLProof{CompleteDER: firstCRL},
		DirectCRLProof{CompleteDER: secondCRL},
	}
	if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{partialLeaf}, proof, options); err != nil {
		t.Fatalf("SLH partial-reason union refused: %v", err)
	}
	proof[0].Proofs = proof[0].Proofs[:1]
	if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{partialLeaf}, proof, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("incomplete SLH reasons accepted: %v", err)
	}
	signerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	stagingSignerPublic, stagingSignerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "SLH indirect CRL signer"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{5, 6, 7, 8},
	}
	signerStagingDER, err := x509.CreateCertificate(rand.Reader, signerTemplate,
		rootTemplate, stagingSignerPublic, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	signerStaging, err := x509.ParseCertificate(signerStagingDER)
	if err != nil {
		t.Fatal(err)
	}
	signerSPKI, err := slhdsa.MarshalSPKI(signerKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	signerDER := signSLHTestCertificate(t, signerStagingDER, signerSPKI, rootKey)
	const indirectURI = "https://ca.example.test/slh-indirect"
	indirectPoints, err := sequence(testCRLDistributionPoint(t,
		indirectURI, nil, signerStaging.RawSubject))
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate.ExtraExtensions = []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{2, 5, 29, 31},
		Value: indirectPoints,
	}}
	indirectLeafStaging, err := x509.CreateCertificate(rand.Reader,
		leafTemplate, rootTemplate, leafPublic, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	indirectLeaf := signSLHTestCertificate(t, indirectLeafStaging, nil, rootKey)
	indirectCRLStaging, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number:     big.NewInt(20),
			ThisUpdate: now.Add(-time.Minute),
			NextUpdate: now.Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 28},
				Critical: true,
				Value:    testCRLIssuingPoint(t, indirectURI, nil, true),
			}},
		}, signerStaging, stagingSignerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	indirectCRL := signSLHTestCRL(t, indirectCRLStaging, signerKey)
	options.MaxCertificates = 4
	options.MaxCRLs = 2
	options.DERLimits.MaxBytes = len(rootDER) + len(indirectLeaf) +
		len(signerDER) + len(indirectCRL) + len(crlDER)
	signerRevocation := []RevocationSet{{Proofs: []RevocationProof{
		DirectCRLProof{CompleteDER: crlDER},
	}}}
	proof[0].Proofs = []RevocationProof{IndirectCRLProof{
		CompleteDER: indirectCRL,
		Signer: CRLSignerPath{
			Certificates: [][]byte{signerDER},
			Revocation:   signerRevocation,
		},
	}}
	if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{indirectLeaf}, proof, options); err != nil {
		t.Fatalf("SLH indirect CRL with signer path refused: %v", err)
	}
	proof[0].Proofs[0] = IndirectCRLProof{CompleteDER: indirectCRL}
	if _, err := VerifySLHChainWithRevocation(rootDER, [][]byte{indirectLeaf}, proof, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("SLH indirect CRL without signer path accepted: %v", err)
	}
	altered := bytes.Clone(leafDER)
	altered[len(altered)-1] ^= 1
	if _, err := VerifySLHChainWithoutRevocation(rootDER, [][]byte{altered}, options); !errors.Is(err, ErrSLHPath) || errors.Is(err, ErrChain) {
		t.Fatalf("altered SLH signature accepted or leaked composite error: %v", err)
	}
	leafTemplate.KeyUsage = x509.KeyUsageCertSign
	classicalUsageDER, err := x509.CreateCertificate(rand.Reader, leafTemplate,
		rootTemplate, leafPublic, stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	classicalUsageLeaf := signSLHTestCertificate(t, classicalUsageDER, nil, rootKey)
	options.DERLimits.MaxBytes = len(rootDER) + len(classicalUsageLeaf)
	if _, err := VerifySLHChainWithoutRevocation(rootDER, [][]byte{classicalUsageLeaf}, options); err != nil {
		t.Fatalf("classical non-CA terminal with keyCertSign was globally refused: %v", err)
	}
	rootTemplate.KeyUsage = 0
	noUsageRootStaging, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, stagingSigner.Public(), stagingSigner)
	if err != nil {
		t.Fatal(err)
	}
	noUsageRoot := signSLHTestCertificate(t, noUsageRootStaging, rootSPKI, rootKey)
	if _, err := VerifySLHChainWithoutRevocation(noUsageRoot, [][]byte{leafDER}, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("PQC issuing CA without KU accepted: %v", err)
	}
	options.DERLimits.MaxBytes = maximum - 1
	if _, err := VerifySLHChainWithoutRevocation(rootDER, [][]byte{leafDER}, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("DER limit bypassed: %v", err)
	}
}

func TestVerifySLHChainPreservesClassicalIssuerAndGenericTerminalUsage(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "classical root without KU"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte{9, 8, 7, 6},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, rootPublic, rootSigner)
	if err != nil {
		t.Fatal(err)
	}
	stagingLeafPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(12),
		Subject:      pkix.Name{CommonName: "SLH subject without KU"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	stagingLeafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate,
		rootTemplate, stagingLeafPublic, rootSigner)
	if err != nil {
		t.Fatal(err)
	}
	leafSPKI, err := slhdsa.MarshalSPKI(leafKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	leafDER := signClassicalTestCertificate(t, stagingLeafDER, leafSPKI, rootSigner)
	maximum := len(rootDER)
	if len(leafDER) > maximum {
		maximum = len(leafDER)
	}
	options := ChainOptions{
		Time:            now,
		Purpose:         x509.ExtKeyUsageClientAuth,
		DERLimits:       DERLimits{MaxBytes: maximum, MaxDepth: 32, MaxElements: 10000},
		MaxCertificates: 3,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	path, err := VerifySLHChainWithoutRevocation(rootDER, [][]byte{leafDER}, options)
	if err != nil {
		t.Fatalf("classical issuer without KU and SLH terminal without DS refused: %v", err)
	}
	if len(path) != 2 {
		t.Fatalf("verified path length %d", len(path))
	}
	metadata, err := path[1].StepCAMetadata()
	if err != nil || metadata.PublicKey == nil {
		t.Fatalf("SLH terminal projection failed: %v", err)
	}
	if _, ok := metadata.PublicKey.(*slhdsa.PublicKey); !ok {
		t.Fatal("SLH terminal projected as another key family")
	}
	leafTemplate.KeyUsage = x509.KeyUsageCertSign
	invalidUsageStaging, err := x509.CreateCertificate(rand.Reader, leafTemplate,
		rootTemplate, stagingLeafPublic, rootSigner)
	if err != nil {
		t.Fatal(err)
	}
	invalidUsageLeaf := signClassicalTestCertificate(t, invalidUsageStaging, leafSPKI, rootSigner)
	options.DERLimits.MaxBytes = len(rootDER) + len(invalidUsageLeaf)
	if _, err := VerifySLHChainWithoutRevocation(rootDER, [][]byte{invalidUsageLeaf}, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("non-CA PQC subject with keyCertSign accepted: %v", err)
	}
	options.Purpose = x509.ExtKeyUsageServerAuth
	if _, err := VerifySLHChainWithoutRevocation(rootDER, [][]byte{leafDER}, options); !errors.Is(err, ErrSLHPath) {
		t.Fatalf("wrong terminal EKU accepted: %v", err)
	}
}

func signClassicalTestCertificate(t *testing.T, stagingDER, subjectSPKI []byte,
	signer ed25519.PrivateKey,
) []byte {
	t.Helper()
	outer, err := splitSequence(stagingDER)
	if err != nil || len(outer) != 3 {
		t.Fatal("invalid staging certificate")
	}
	fields, err := splitSequence(outer[0].full)
	if err != nil {
		t.Fatal(err)
	}
	start := 0
	if fields[0].tag == 0xa0 {
		start++
	}
	var content []byte
	for index, field := range fields {
		if index == start+5 {
			content = append(content, subjectSPKI...)
		} else {
			content = append(content, field.full...)
		}
	}
	tbsDER := wrapDER(0x30, content)
	signature := ed25519.Sign(signer, tbsDER)
	signatureDER, err := asn1.Marshal(asn1.BitString{
		Bytes:     signature,
		BitLength: 8 * len(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope := append(bytes.Clone(tbsDER), outer[1].full...)
	envelope = append(envelope, signatureDER...)
	return wrapDER(0x30, envelope)
}

func signSLHTestCRL(t *testing.T, stagingDER []byte, signer *slhdsa.PrivateKey) []byte {
	t.Helper()
	outer, err := splitSequence(stagingDER)
	if err != nil || len(outer) != 3 {
		t.Fatal("invalid staging CRL")
	}
	fields, err := splitSequence(outer[0].full)
	if err != nil {
		t.Fatal(err)
	}
	algorithmIndex := 0
	if fields[0].tag == 0x02 {
		algorithmIndex = 1
	}
	oid, err := signer.Profile().OID()
	if err != nil {
		t.Fatal(err)
	}
	algorithmDER, err := asn1.Marshal(struct{ Algorithm asn1.ObjectIdentifier }{oid})
	if err != nil {
		t.Fatal(err)
	}
	var content []byte
	for index, field := range fields {
		if index == algorithmIndex {
			content = append(content, algorithmDER...)
		} else {
			content = append(content, field.full...)
		}
	}
	tbsDER := wrapDER(0x30, content)
	signature, err := signer.SignMessage(rand.Reader, tbsDER)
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
	return wrapDER(0x30, envelope)
}

func signSLHTestCertificate(t *testing.T, stagingDER, subjectSPKI []byte,
	signer *slhdsa.PrivateKey,
) []byte {
	t.Helper()
	outer, err := splitSequence(stagingDER)
	if err != nil || len(outer) != 3 {
		t.Fatal("invalid staging certificate")
	}
	fields, err := splitSequence(outer[0].full)
	if err != nil {
		t.Fatal(err)
	}
	start := 0
	if fields[0].tag == 0xa0 {
		start++
	}
	oid, err := signer.Profile().OID()
	if err != nil {
		t.Fatal(err)
	}
	algorithmDER, err := asn1.Marshal(struct{ Algorithm asn1.ObjectIdentifier }{oid})
	if err != nil {
		t.Fatal(err)
	}
	var content []byte
	for index, field := range fields {
		switch index {
		case start + 1:
			content = append(content, algorithmDER...)
		case start + 5:
			if subjectSPKI != nil {
				content = append(content, subjectSPKI...)
			} else {
				content = append(content, field.full...)
			}
		default:
			content = append(content, field.full...)
		}
	}
	tbsDER := wrapDER(0x30, content)
	signature, err := signer.SignMessage(rand.Reader, tbsDER)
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
	return wrapDER(0x30, envelope)
}
