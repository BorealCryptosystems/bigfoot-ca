// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSoftCASSLHCreateRenewAndCRL(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	rootDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "softcas SLH root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := apiv1.ParseSLHCertificate(rootDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	cas, err := New(context.Background(), apiv1.Options{
		SLHCertificateChain: []apiv1.X509Certificate{root},
		SLHSigner:           rootKey,
		SLHDERLimits:        limits,
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile("../../../crypto/slhx509/testdata/slh-dsa-sha2-128s-request.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public SLH CSR fixture")
	}
	csr, err := apiv1.ParseSLHRequest(block.Bytes, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "softcas SLH leaf"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	issued, err := cas.CreateSLHCertificate(&apiv1.CreateSLHCertificateRequest{
		Template: leafTemplate,
		CSR:      csr,
		Lifetime: time.Hour,
	})
	if err != nil || issued == nil || len(issued.CertificateChain) != 1 {
		t.Fatalf("SLH SoftCAS issuance failed: %v", err)
	}
	issuedDER := issued.Certificate.RawDER()
	options := composite.ChainOptions{
		Time:            time.Now(),
		Purpose:         x509.ExtKeyUsageClientAuth,
		DERLimits:       limits,
		MaxCertificates: 3,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
		[][]byte{issuedDER}, options); err != nil {
		t.Fatalf("issued certificate failed path verification: %v", err)
	}
	renewed, err := cas.RenewSLHCertificate(&apiv1.RenewSLHCertificateRequest{
		Template:       leafTemplate,
		OldCertificate: issued.Certificate,
		Lifetime:       time.Hour,
	})
	if err != nil || renewed == nil {
		t.Fatalf("SLH SoftCAS renewal failed: %v", err)
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
		[][]byte{renewed.Certificate.RawDER()}, options); err != nil {
		t.Fatalf("renewed certificate failed path verification: %v", err)
	}
	if _, err := cas.RenewSLHCertificate(&apiv1.RenewSLHCertificateRequest{
		Template:       leafTemplate,
		OldCertificate: issued.Certificate,
		OldIssuerDER:   issuedDER,
		Lifetime:       time.Hour,
	}); err == nil {
		t.Fatal("SoftCAS accepted a historical issuer that did not sign the old leaf")
	}
	crl, err := cas.CreateSLHCRL(&apiv1.CreateCRLRequest{
		RevocationList: &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: now.Add(-time.Minute),
			NextUpdate: now.Add(time.Hour),
		},
	})
	if err != nil || crl == nil {
		t.Fatalf("SLH SoftCAS CRL failed: %v", err)
	}
	if _, err := composite.VerifySLHChainWithLeafCRL(rootDER,
		[][]byte{issuedDER}, crl.CRL, options); err != nil {
		t.Fatalf("SoftCAS CRL failed leaf verification: %v", err)
	}
	revoked, err := cas.RevokeCertificate(&apiv1.RevokeCertificateRequest{
		SerialNumber: "2",
	})
	if err != nil || revoked == nil {
		t.Fatalf("SLH revocation handoff failed: %v", err)
	}
	if _, err := cas.GetSigner(); err == nil {
		t.Fatal("SLH issuer exposed a classical signer route")
	}
	_, classicalKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicalCSRDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "classical subject"}},
		classicalKey)
	if err != nil {
		t.Fatal(err)
	}
	classicalCSR, err := apiv1.ParseClassicRequest(classicalCSRDER)
	if err != nil {
		t.Fatal(err)
	}
	classicalIssued, err := cas.CreateSLHCertificate(&apiv1.CreateSLHCertificateRequest{
		Template: leafTemplate,
		CSR:      classicalCSR,
		Lifetime: time.Hour,
	})
	if err != nil {
		t.Fatalf("SLH issuer refused signed classical CSR: %v", err)
	}
	options.Time = time.Now()
	if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
		[][]byte{classicalIssued.Certificate.RawDER()}, options); err != nil {
		t.Fatalf("SLH-issued classical subject failed path verification: %v", err)
	}
	classicalRekey, err := cas.RenewSLHCertificate(&apiv1.RenewSLHCertificateRequest{
		Template:       leafTemplate,
		OldCertificate: issued.Certificate,
		NewCSR:         &classicalCSR,
		Lifetime:       time.Hour,
	})
	if err != nil {
		t.Fatalf("SLH certificate rekey with classical subject failed: %v", err)
	}
	options.Time = time.Now()
	if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
		[][]byte{classicalRekey.Certificate.RawDER()}, options); err != nil {
		t.Fatalf("classical rekey failed path verification: %v", err)
	}
	if _, err := apiv1.ParseClassicRequest(classicalCSRDER[:len(classicalCSRDER)-1]); err == nil {
		t.Fatal("truncated classical CSR accepted")
	}
	wrongKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	cas.SLHSigner = wrongKey
	if _, err := cas.CreateSLHCertificate(&apiv1.CreateSLHCertificateRequest{
		Template: leafTemplate,
		CSR:      csr,
		Lifetime: time.Hour,
	}); err == nil {
		t.Fatal("SoftCAS signed with a key unrelated to its issuer certificate")
	}
}
