package softcas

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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func TestSoftCASCompositeIssuance(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				t.Fatal(err)
			}
			defer clear(password)
			path := filepath.Join(t.TempDir(), "issuer.pem")
			spki, err := localkey.CreateEncrypted(path, profile, password)
			if err != nil {
				t.Fatal(err)
			}
			issuerKey, err := localkey.OpenEncrypted(path, profile, spki, password)
			if err != nil {
				t.Fatal(err)
			}
			rootTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "composite root"},
				NotBefore:             time.Now().Add(-time.Minute),
				NotAfter:              time.Now().Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			rootDER, err := issuerKey.CreateCertificate(rootTemplate, nil, issuerKey.PublicKey(), limits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := apiv1.ParseCompositeCertificate(rootDER, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			configuredChain := []apiv1.X509Certificate{root}
			ca, err := New(context.Background(), apiv1.Options{
				CompositeCertificateChain: configuredChain,
				CompositeSigner:           issuerKey,
				CompositeDERLimits:        limits,
			})
			if err != nil {
				t.Fatal(err)
			}
			configuredChain[0] = apiv1.X509Certificate{}
			subjectKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "issued.example.invalid"},
				DNSNames: []string{"issued.example.invalid"},
			}, subjectKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := apiv1.ParseCompositeRequest(csrDER, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			parsedCSR, err := csr.Composite()
			if err != nil {
				t.Fatal(err)
			}
			model, err := x509util.NewCertificateFromCompositeRequest(parsedCSR)
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate := model.GetCertificate()
			leafTemplate.SerialNumber = big.NewInt(2)
			request := &apiv1.CreateCompositeCertificateRequest{
				Template: leafTemplate,
				CSR:      csr,
				Lifetime: time.Hour,
			}
			response, err := ca.CreateCompositeCertificate(request)
			if err != nil {
				t.Fatal(err)
			}
			issued, err := response.Certificate.Composite()
			if err != nil || issued.VerifySignature(issuerKey.PublicKey()) != nil {
				t.Fatalf("issued signature: %v", err)
			}
			metadata, err := issued.Metadata()
			if err != nil || len(metadata.DNSNames) != 1 || metadata.DNSNames[0] != "issued.example.invalid" {
				t.Fatalf("issued SAN from signed CSR: %v", err)
			}
			subjectPublic, err := subjectKey.PublicKey()
			if err != nil || !bytes.Equal(issued.SubjectPublicKey().Bytes(), subjectPublic.Bytes()) {
				t.Fatalf("issued subject key: %v", err)
			}
			if len(response.CertificateChain) != 1 || !bytes.Equal(response.CertificateChain[0].RawDER(), rootDER) {
				t.Fatal("issuer chain DER changed")
			}
			if _, err := ca.RevokeCertificate(&apiv1.RevokeCertificateRequest{
				SerialNumber: metadata.SerialNumber.String(), PassiveOnly: true,
			}); err != nil {
				t.Fatalf("composite passive revocation: %v", err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			crlResponse, err := ca.CreateCompositeCRL(&apiv1.CreateCRLRequest{
				RevocationList: &x509.RevocationList{
					Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
					RevokedCertificateEntries: []x509.RevocationListEntry{{
						SerialNumber: metadata.SerialNumber, RevocationTime: now,
					}},
				},
			})
			if err != nil {
				t.Fatalf("composite CRL creation: %v", err)
			}
			crl, err := composite.ParseRevocationList(crlResponse.CRL, limits)
			if err != nil || crl.VerifySignature(issuerKey.PublicKey()) != nil ||
				len(crl.RevokedEntries()) != 1 {
				t.Fatalf("composite CRL verification: %v", err)
			}
			if _, err := ca.CreateCompositeCRL(nil); err == nil {
				t.Fatal("missing composite CRL request accepted")
			}
			renew := &apiv1.RenewCompositeCertificateRequest{
				Template: &x509.Certificate{
					SerialNumber: big.NewInt(3),
					Subject:      pkix.Name{CommonName: "issued.example.invalid"},
					KeyUsage:     x509.KeyUsageDigitalSignature,
				},
				OldCertificate: response.Certificate,
				Lifetime:       time.Hour,
			}
			renewed, err := ca.RenewCompositeCertificate(renew)
			if err != nil {
				t.Fatal(err)
			}
			renewedCert, err := renewed.Certificate.Composite()
			if err != nil || !bytes.Equal(renewedCert.SubjectPublicKey().Bytes(), subjectPublic.Bytes()) {
				t.Fatalf("renewal changed subject key: %v", err)
			}
			newKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			newCSRDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "issued.example.invalid"},
			}, newKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			newCSR, err := apiv1.ParseCompositeRequest(newCSRDER, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			renew.Template.SerialNumber = big.NewInt(4)
			renew.NewCSR = &newCSR
			rekeyed, err := ca.RenewCompositeCertificate(renew)
			if err != nil {
				t.Fatal(err)
			}
			rekeyedCert, err := rekeyed.Certificate.Composite()
			newPublic, publicErr := newKey.PublicKey()
			if err != nil || publicErr != nil || !bytes.Equal(rekeyedCert.SubjectPublicKey().Bytes(), newPublic.Bytes()) {
				t.Fatalf("rekey did not take signed CSR key: %v, %v", err, publicErr)
			}
			tamperedOld := bytes.Clone(response.Certificate.RawDER())
			tamperedOld[len(tamperedOld)-1] ^= 1
			badOld, err := apiv1.ParseCompositeCertificate(tamperedOld, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			renew.OldCertificate = badOld
			if _, err := ca.RenewCompositeCertificate(renew); err == nil {
				t.Fatal("invalid old certificate signature accepted")
			}
			renew.OldCertificate = response.Certificate
			foreignIssuer, err := x509.ParseCertificate(rootDER)
			if err != nil {
				t.Fatal(err)
			}
			foreignIssuer.RawSubject = nil
			foreignIssuer.Subject = pkix.Name{CommonName: "different issuer"}
			foreignOldDER, err := issuerKey.CreateCertificate(&x509.Certificate{
				SerialNumber: big.NewInt(42),
				Subject:      pkix.Name{CommonName: "issued.example.invalid"},
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
			}, foreignIssuer, subjectPublic, limits)
			if err != nil {
				t.Fatal(err)
			}
			foreignOld, err := apiv1.ParseCompositeCertificate(foreignOldDER, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			renew.OldCertificate = foreignOld
			if _, err := ca.RenewCompositeCertificate(renew); err == nil {
				t.Fatal("old certificate with foreign issuer name accepted")
			}
			renew.OldCertificate = response.Certificate
			if _, err := ca.CreateCertificate(&apiv1.CreateCertificateRequest{
				Template: &x509.Certificate{}, Lifetime: time.Hour,
			}); err == nil {
				t.Fatal("composite issuer accepted classical request")
			}
			tampered := bytes.Clone(csrDER)
			tampered[len(tampered)-1] ^= 1
			if _, err := apiv1.ParseCompositeRequest(tampered, profile, limits); err == nil {
				t.Fatal("tampered composite CSR accepted")
			}
			if _, err := ca.CreateCompositeCertificate(&apiv1.CreateCompositeCertificateRequest{
				Template: request.Template, Lifetime: time.Hour,
			}); err == nil {
				t.Fatal("missing composite CSR accepted")
			}
			otherProfile := composite.MLDSA44Ed25519
			if profile == otherProfile {
				otherProfile = composite.MLDSA65P256
			}
			otherKey, err := composite.Generate(otherProfile)
			if err != nil {
				t.Fatal(err)
			}
			otherDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "other.example.invalid"},
			}, otherKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			otherCSR, err := apiv1.ParseCompositeRequest(otherDER, otherProfile, limits)
			if err != nil {
				t.Fatal(err)
			}
			request.CSR = otherCSR
			mixed, err := ca.CreateCompositeCertificate(request)
			if err != nil {
				t.Fatal(err)
			}
			child, err := mixed.Certificate.Composite()
			if err != nil || child.Profile() != profile || child.SubjectPublicKey().Profile() != otherProfile ||
				child.VerifySignature(issuerKey.PublicKey()) != nil {
				t.Fatalf("mixed profiles were not bound to their proper roles: %v", err)
			}
			if _, err := apiv1.ParseCompositeRequest(otherDER, profile, limits); err == nil {
				t.Fatal("CSR accepted under an incorrect subject algorithm")
			}
			renew.NewCSR = &otherCSR
			if _, err := ca.RenewCompositeCertificate(renew); err == nil {
				t.Fatal("foreign rekey profile accepted")
			}
		})
	}
}

func TestSoftCASCompositeConfigurationRefusals(t *testing.T) {
	if _, err := New(context.Background(), apiv1.Options{
		CompositeCertificateChain: []apiv1.X509Certificate{{}},
	}); err == nil {
		t.Fatal("composite chain without signer accepted")
	}
	if _, err := New(context.Background(), apiv1.Options{
		CompositeCertificateChain: []apiv1.X509Certificate{{}},
		CompositeSigner:           (*localkey.Signer)(nil),
		CertificateChain:          []*x509.Certificate{{}},
	}); err == nil {
		t.Fatal("mixed issuer configuration accepted")
	}
}
