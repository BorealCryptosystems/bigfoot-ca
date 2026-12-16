package x509util

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestNewCertificateFromCompositeRequest(t *testing.T) {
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
			key, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			der, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "subject.example.invalid"},
				DNSNames: []string{"subject.example.invalid"},
			}, key, limits)
			if err != nil {
				t.Fatal(err)
			}
			request, err := composite.ParseCertificateRequest(der, limits)
			if err != nil {
				t.Fatal(err)
			}
			model, err := NewCertificateFromCompositeRequest(request)
			if err != nil {
				t.Fatal(err)
			}
			certificate := model.GetCertificate()
			public, ok := certificate.PublicKey.(*composite.PublicKey)
			goCSR, err := x509.ParseCertificateRequest(der)
			if err != nil {
				t.Fatal(err)
			}
			if !ok || certificate.Subject.CommonName != "subject.example.invalid" ||
				len(certificate.ExtraExtensions) != 1 || len(goCSR.Extensions) != 1 ||
				!bytes.Equal(certificate.ExtraExtensions[0].Value, goCSR.Extensions[0].Value) ||
				!bytes.Equal(public.Bytes(), request.SubjectPublicKey().Bytes()) {
				t.Fatal("composite CSR fields or key lost in Step-CA template model")
			}
			templated, err := NewCertificateFromCompositeRequest(request,
				WithTemplate(DefaultLeafTemplate,
					CreateTemplateData("templated.example.invalid", []string{"templated.example.invalid"})))
			if err != nil || templated.GetCertificate().Subject.CommonName != "templated.example.invalid" {
				t.Fatalf("Step-CA template on composite CSR: %v", err)
			}
			if _, err := NewCertificateFromCompositeRequest(request,
				WithTemplate(`{"subject":`, NewTemplateData())); err == nil {
				t.Fatal("invalid Step-CA template accepted")
			}
			tampered := bytes.Clone(der)
			tampered[len(tampered)-1] ^= 1
			bad, err := composite.ParseCertificateRequest(tampered, limits)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewCertificateFromCompositeRequest(bad); err == nil {
				t.Fatal("tampered composite CSR admitted to template model")
			}
		})
	}
}
