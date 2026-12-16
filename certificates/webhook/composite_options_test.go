package webhook

import (
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func TestCompositeWebhookPublicKey(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		key, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		request := &x509.CertificateRequest{PublicKey: public}
		body, err := NewRequestBody(WithX509CertificateRequest(request))
		if err != nil {
			t.Fatal(err)
		}
		encoded := body.X509CertificateRequest.PublicKey
		parsed, err := composite.ParseSubjectPublicKeyInfo(encoded, composite.DERLimits{
			MaxBytes: len(encoded), MaxDepth: 4, MaxElements: 16,
		})
		name, nameErr := profile.Name()
		if err != nil || nameErr != nil || parsed.Profile() != profile ||
			body.X509CertificateRequest.PublicKeyAlgorithm != name {
			t.Fatalf("composite webhook key: %v, %v", err, nameErr)
		}
		certificateBody, err := NewRequestBody(
			WithX509Certificate(&x509util.Certificate{}, &x509.Certificate{PublicKey: public}),
			WithX5CCertificate(&x509.Certificate{PublicKey: public}),
		)
		if err != nil || certificateBody.X509Certificate.PublicKeyAlgorithm != name ||
			certificateBody.X5CCertificate.PublicKeyAlgorithm != name {
			t.Fatalf("composite certificate webhook key: %v", err)
		}
	}
	if _, err := NewRequestBody(WithX509CertificateRequest(
		&x509.CertificateRequest{PublicKey: struct{}{}})); err == nil {
		t.Fatal("unsupported webhook key accepted")
	}
}
