// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// The source templates are made by Go X.509, then their signed TBS is rebuilt
// and signed with real keys. No private test key or signed fixture is stored.
func TestMixedSLHCertificateParseProbe(t *testing.T) {
	rsaIssuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	profile := slhdsa.Profiles()[0]
	slhIssuer, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	slhSPKI, err := slhdsa.MarshalSPKI(slhIssuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	algorithm, err := asn1.Marshal(struct {
		OID asn1.ObjectIdentifier
	}{OID: mustSLHOID(t, profile)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "slh-issuer.example.invalid"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rsaRootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, &rsaIssuer.PublicKey, rsaIssuer)
	if err != nil {
		t.Fatal(err)
	}
	slhRootDER := rewrapProbeCertificate(t, rsaRootDER, algorithm, slhSPKI,
		func(tbs []byte) ([]byte, error) {
			return slhIssuer.SignMessage(rand.Reader, tbs)
		})
	slhRoot, err := x509.ParseCertificate(slhRootDER)
	if err != nil || slhRoot.PublicKey != nil {
		t.Fatalf("Go SLH root parse: %v", err)
	}
	slhRootParts, _ := splitSequence(slhRootDER)
	if err := slhdsa.Verify(slhIssuer.PublicKey(), profile,
		slhRootParts[0].full, mustProbeSignature(t, slhRootParts[2])); err != nil {
		t.Fatalf("SLH root signature: %v", err)
	}

	rsaSubject, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf.example.invalid"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	rsaLeafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate,
		rootTemplate, &rsaSubject.PublicKey, rsaIssuer)
	if err != nil {
		t.Fatal(err)
	}
	slhSignedRSADER := rewrapProbeCertificate(t, rsaLeafDER, algorithm, nil,
		func(tbs []byte) ([]byte, error) {
			return slhIssuer.SignMessage(rand.Reader, tbs)
		})
	slhSignedRSA, err := x509.ParseCertificate(slhSignedRSADER)
	if err != nil || slhSignedRSA.PublicKey == nil {
		t.Fatalf("Go RSA subject under SLH signature: %v", err)
	}
	outer, _ := splitSequence(slhSignedRSADER)
	if err := slhdsa.Verify(slhIssuer.PublicKey(), profile,
		outer[0].full, mustProbeSignature(t, outer[2])); err != nil {
		t.Fatalf("SLH issuer signature on RSA subject: %v", err)
	}
	altered := bytes.Clone(mustProbeSignature(t, outer[2]))
	altered[len(altered)-1] ^= 1
	if err := slhdsa.Verify(slhIssuer.PublicKey(), profile,
		outer[0].full, altered); err == nil {
		t.Fatal("altered mixed-certificate signature accepted")
	}

	rsaSignedSLHDER := rewrapProbeCertificate(t, rsaLeafDER, nil, slhSPKI,
		func(tbs []byte) ([]byte, error) {
			hash := sha256.Sum256(tbs)
			return rsa.SignPKCS1v15(rand.Reader, rsaIssuer, crypto.SHA256, hash[:])
		})
	rsaSignedSLH, err := x509.ParseCertificate(rsaSignedSLHDER)
	if err != nil || rsaSignedSLH.PublicKey != nil {
		t.Fatalf("Go SLH subject under RSA signature: %v", err)
	}
	rsaRoot, err := x509.ParseCertificate(rsaRootDER)
	if err != nil || rsaSignedSLH.CheckSignatureFrom(rsaRoot) != nil {
		t.Fatalf("RSA issuer signature on SLH subject: %v", err)
	}
	// Go accepts the classical issuer signature even though it cannot parse
	// the SLH subject key. A caller must route this accepted path to the SLH validator
	// before claiming the complete certificate has been validated.
	route, err := ClassifyPathEvidence(rsaRootDER, [][]byte{rsaSignedSLHDER},
		nil, ChainOptions{
			DERLimits: DERLimits{
				MaxBytes:    1 << 20,
				MaxDepth:    32,
				MaxElements: 10000,
			},
			MaxCertificates: 2,
			MaxCRLs:         1,
		})
	if err != nil || route != PathRouteSLH {
		t.Fatalf("Go-accepted SLH subject route = %d, %v", route, err)
	}
}

func mustSLHOID(t *testing.T, profile slhdsa.Profile) asn1.ObjectIdentifier {
	t.Helper()
	oid, err := profile.OID()
	if err != nil {
		t.Fatal(err)
	}
	return oid
}

func rewrapProbeCertificate(t *testing.T, source, algorithm, spki []byte,
	sign func([]byte) ([]byte, error)) []byte {
	t.Helper()
	outer, err := splitSequence(source)
	if err != nil || len(outer) != 3 {
		t.Fatal("invalid source certificate")
	}
	fields, err := splitSequence(outer[0].full)
	if err != nil || len(fields) < 7 {
		t.Fatal("invalid source TBS")
	}
	if algorithm == nil {
		algorithm = outer[1].full
	} else {
		fields[2].full = algorithm
	}
	if spki != nil {
		fields[6].full = spki
	}
	parts := make([][]byte, len(fields))
	for i, field := range fields {
		parts[i] = field.full
	}
	tbs, err := sequence(parts...)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sign(tbs)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := sequence(tbs, algorithm, bitString(signature))
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func mustProbeSignature(t *testing.T, element derElement) []byte {
	t.Helper()
	signature, err := parseAlignedBits(element)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}
