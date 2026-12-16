// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/internal/constraints"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSignSLHWithContext(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	a := testAuthority(t)
	a.config.AuthorityConfig.X509Profile = profile.String()
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	rootDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SLH issuer"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := casapi.ParseSLHCertificate(rootDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	rootMetadata, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	a.rootX509Certs = []*x509.Certificate{rootMetadata}
	service, err := softcas.New(context.Background(), casapi.Options{
		SLHCertificateChain: []casapi.X509Certificate{root},
		SLHSigner:           issuerKey, SLHDERLimits: limits,
	})
	if err != nil {
		t.Fatal(err)
	}
	a.x509CAService = service
	a.intermediateX509Certs, err = compositeConstraintCertificates([]casapi.X509Certificate{root})
	if err != nil {
		t.Fatal(err)
	}
	a.constraintsEngine = constraints.New(a.intermediateX509Certs...)
	if err := a.db.Shutdown(); err != nil {
		t.Fatal(err)
	}
	store, err := db.New(&db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "step.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Shutdown()
	a.db = store
	key, err := jose.ReadKey("testdata/secrets/step_cli_key_priv.jwk", jose.WithPassword([]byte("pass")))
	if err != nil {
		t.Fatal(err)
	}
	ott, err := generateToken("smallstep test", "step-cli", testAudiences.Sign[0],
		[]string{"test.smallstep.com"}, time.Now(), key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := provisioner.NewContextWithMethod(context.Background(), provisioner.SignMethod)
	signOptions, err := a.Authorize(ctx, ott)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "smallstep test"},
		DNSNames: []string{"test.smallstep.com"},
	}, subjectKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := casapi.ParseSLHRequest(csrDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignSLHWithContext(ctx, casapi.X509Request{}, provisioner.SignOptions{}, signOptions...); err == nil {
		t.Fatal("missing CSR accepted")
	}
	if _, err := a.SignSLHWithContext(ctx, csr, provisioner.SignOptions{}); err == nil {
		t.Fatal("missing provisioner accepted")
	}
	invalidName := provisioner.CertificateModifierFunc(
		func(cert *x509.Certificate, _ provisioner.SignOptions) error {
			cert.DNSNames = []string{"_bad.example.invalid"}
			return nil
		})
	invalidOptions := append([]provisioner.SignOption(nil), signOptions...)
	invalidOptions = append(invalidOptions, invalidName)
	if _, err := a.SignSLHWithContext(ctx, csr,
		provisioner.SignOptions{}, invalidOptions...); err == nil {
		t.Fatal("unverifiable DNS added by modifier was signed")
	}
	chain, err := a.SignSLHWithContext(ctx, csr, provisioner.SignOptions{}, signOptions...)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 || !bytes.Equal(chain[1].RawDER(), rootDER) {
		t.Fatal("issuer chain lost")
	}
	issued, err := chain[0].SLH()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := root.SLH()
	if err != nil || issued.VerifySignature(issuer) != nil {
		t.Fatalf("issuer signature: %v", err)
	}
	projection, err := x509.ParseCertificate(issued.RawDER())
	if err != nil || len(projection.DNSNames) != 1 || projection.DNSNames[0] != "test.smallstep.com" {
		t.Fatalf("issued metadata: %v", err)
	}
}
