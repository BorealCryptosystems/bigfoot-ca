// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"
)

func TestClassifyCertificateChainPrototype(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "classic.example.invalid"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	classic, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../slhx509/testdata/slh-dsa-sha2-128s-self.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public SLH fixture")
	}
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	tests := []struct {
		name string
		path [][]byte
		want PathRoute
	}{
		{"classic", [][]byte{classic}, PathRouteClassic},
		{"SLH leaf", [][]byte{block.Bytes}, PathRouteSLH},
		{"SLH issuer with classic leaf", [][]byte{block.Bytes, classic}, PathRouteSLH},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := classifyCertificateChain(classic, test.path, limits, 4)
			if err != nil || got != test.want {
				t.Fatalf("route = %d, %v; want %d", got, err, test.want)
			}
		})
	}
	if _, err := classifyCertificateChain(classic, [][]byte{block.Bytes}, limits, 1); !errors.Is(err, ErrPathRoute) {
		t.Fatalf("unbounded path admitted: %v", err)
	}
	limits.MaxBytes = len(block.Bytes) - 1
	if _, err := classifyCertificateChain(classic, [][]byte{block.Bytes}, limits, 4); !errors.Is(err, ErrPathRoute) {
		t.Fatalf("oversized SLH certificate admitted: %v", err)
	}
	limits.MaxBytes = 1 << 20
	if _, err := classifyCertificateChain(classic, [][]byte{append(bytes.Clone(block.Bytes), 0)}, limits, 4); !errors.Is(err, ErrPathRoute) {
		t.Fatalf("trailing DER admitted: %v", err)
	}
}

func TestClassifyPathEvidencePrototype(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "route.example.invalid"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	classic, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(classic)
	if err != nil {
		t.Fatal(err)
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: template.NotBefore,
		NextUpdate: template.NotAfter,
	}, issuer, private)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../slhx509/testdata/slh-dsa-sha2-128s-self.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("invalid public SLH fixture")
	}
	var envelope struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(crlDER, &envelope); err != nil {
		t.Fatal(err)
	}
	var slhAlgorithm struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(block.Bytes, &slhAlgorithm); err != nil {
		t.Fatal(err)
	}
	envelope.Algorithm = slhAlgorithm.Algorithm
	slhMarkedCRL, err := asn1.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	options := ChainOptions{
		DERLimits:       DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000},
		MaxCertificates: 4,
		MaxCRLs:         2,
	}
	path := [][]byte{classic}
	crlProof := []RevocationSet{{Proofs: []RevocationProof{
		DirectCRLProof{CompleteDER: slhMarkedCRL},
	}}}
	if got, err := classifyPathEvidence(classic, path, crlProof, options); err != nil || got != PathRouteSLH {
		t.Fatalf("SLH CRL route = %d, %v", got, err)
	}
	var version, innerAlgorithm asn1.RawValue
	remaining, err := asn1.Unmarshal(envelope.TBS.Bytes, &version)
	if err != nil {
		t.Fatal(err)
	}
	remaining, err = asn1.Unmarshal(remaining, &innerAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	slhInnerDER, err := asn1.Marshal(slhAlgorithm.Algorithm)
	if err != nil {
		t.Fatal(err)
	}
	innerMarked := envelope
	innerMarked.Algorithm = issuerSignatureAlgorithm(t, crlDER)
	innerMarked.TBS = asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      append(append(bytes.Clone(version.FullBytes), slhInnerDER...), remaining...),
	}
	innerMarkedCRL, err := asn1.Marshal(innerMarked)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := classifyPathEvidence(classic, path, []RevocationSet{{Proofs: []RevocationProof{
		DirectCRLProof{CompleteDER: innerMarkedCRL},
	}}}, options); err != nil || got != PathRouteSLH {
		t.Fatalf("SLH inner CRL algorithm route = %d, %v", got, err)
	}
	if got, err := classifyPathEvidence(classic, path, []RevocationSet{{Proofs: []RevocationProof{
		DirectCRLProof{CompleteDER: crlDER},
	}}}, options); err != nil || got != PathRouteClassic {
		t.Fatalf("classic evidence route = %d, %v", got, err)
	}
	indirect := []RevocationSet{{Proofs: []RevocationProof{
		IndirectCRLProof{
			CompleteDER: crlDER,
			Signer: CRLSignerPath{
				Certificates: [][]byte{block.Bytes},
				Revocation:   []RevocationSet{{}},
			},
		},
	}}}
	if got, err := classifyPathEvidence(classic, path, indirect, options); err != nil || got != PathRouteSLH {
		t.Fatalf("SLH indirect signer route = %d, %v", got, err)
	}
	cycle := []RevocationSet{{Proofs: []RevocationProof{
		IndirectCRLProof{
			CompleteDER: crlDER,
			Signer: CRLSignerPath{
				Certificates: [][]byte{classic},
				Revocation:   []RevocationSet{{}},
			},
		},
	}}}
	if _, err := classifyPathEvidence(classic, path, cycle, options); !errors.Is(err, ErrPathRoute) {
		t.Fatalf("cyclic signer path admitted: %v", err)
	}
	options.MaxCertificates = 3
	if _, err := classifyPathEvidence(classic, path, indirect, options); !errors.Is(err, ErrPathRoute) {
		t.Fatalf("certificate budget bypassed: %v", err)
	}
	options.MaxCertificates = 4
	options.MaxCRLs = 0
	if _, err := classifyPathEvidence(classic, path, crlProof, options); !errors.Is(err, ErrPathRoute) {
		t.Fatalf("CRL budget bypassed: %v", err)
	}
}

func issuerSignatureAlgorithm(t *testing.T, encoded []byte) pkix.AlgorithmIdentifier {
	t.Helper()
	var envelope struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if rest, err := asn1.Unmarshal(encoded, &envelope); err != nil || len(rest) != 0 {
		t.Fatal("invalid test CRL")
	}
	return envelope.Algorithm
}
