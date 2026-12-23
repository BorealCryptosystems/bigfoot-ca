package apiv1

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func testClassicDER(t *testing.T) ([]byte, []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificate, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "classic.example.invalid"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "classic.example.invalid"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, public, private)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "classic.example.invalid"},
	}, private)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, request
}

func TestX509VariantClassicAndRefusals(t *testing.T) {
	certificateDER, requestDER := testClassicDER(t)
	certificate, err := ParseClassicCertificate(certificateDER)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certificate.RawDER(), certificateDER) {
		t.Fatal("classic certificate DER changed")
	}
	parsedCertificate, err := certificate.Classic()
	if err != nil || parsedCertificate.PublicKeyAlgorithm != x509.Ed25519 {
		t.Fatalf("classic certificate parse: %v", err)
	}
	parsedCertificate.Raw[0] ^= 1
	if !bytes.Equal(certificate.RawDER(), certificateDER) {
		t.Fatal("caller mutated stored certificate DER")
	}
	if _, err := certificate.Composite(); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("classic certificate admitted as composite: %v", err)
	}

	request, err := ParseClassicRequest(requestDER)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(request.RawDER(), requestDER) {
		t.Fatal("classic request DER changed")
	}
	parsedRequest, err := request.Classic()
	if err != nil || parsedRequest.CheckSignature() != nil {
		t.Fatalf("classic request signature: %v", err)
	}
	if _, err := request.Composite(); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("classic request admitted as composite: %v", err)
	}
	if _, err := ParseClassicCertificate(nil); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("empty certificate admitted: %v", err)
	}
	if _, err := ParseClassicRequest([]byte{0x30, 0x00}); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("malformed request admitted: %v", err)
	}
	if _, err := (X509Certificate{}).Classic(); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("zero certificate admitted: %v", err)
	}
	if _, err := (X509Request{}).Composite(); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("zero request admitted: %v", err)
	}
}

func TestX509VariantCompositeAndRefusals(t *testing.T) {
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	classicDER, classicRequest := testClassicDER(t)
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		t.Run(profileNameForTest(profile), func(t *testing.T) {
			key, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			certificateDER, err := composite.CreateCertificate(&x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "composite.example.invalid"},
				NotBefore:             now.Add(-time.Minute),
				NotAfter:              now.Add(time.Hour),
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              x509.KeyUsageCertSign,
			}, nil, public, key, limits)
			if err != nil {
				t.Fatal(err)
			}
			certificate, err := ParseCompositeCertificate(certificateDER, profile, limits)
			if err != nil || !bytes.Equal(certificate.RawDER(), certificateDER) {
				t.Fatalf("composite certificate DER: %v", err)
			}
			parsedCertificate, err := certificate.Composite()
			if err != nil || parsedCertificate.VerifySignature(public) != nil {
				t.Fatalf("composite certificate signature: %v", err)
			}
			if _, err := ParseClassicCertificate(certificateDER); !errors.Is(err, ErrX509Variant) {
				t.Fatalf("composite certificate admitted as classic: %v", err)
			}
			if _, err := ParseCompositeCertificate(classicDER, profile, limits); !errors.Is(err, ErrX509Variant) {
				t.Fatalf("classic certificate admitted as composite: %v", err)
			}
			restricted := limits
			restricted.MaxBytes = len(certificateDER) - 1
			requireCompositeDERRefusal(t, certificateDER, profile, restricted)

			requestDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "composite.example.invalid"},
			}, key, limits)
			if err != nil {
				t.Fatal(err)
			}
			request, err := ParseCompositeRequest(requestDER, profile, limits)
			if err != nil || !bytes.Equal(request.RawDER(), requestDER) {
				t.Fatalf("composite request DER: %v", err)
			}
			if _, err := request.Classic(); !errors.Is(err, ErrX509Variant) {
				t.Fatalf("composite request admitted as classic: %v", err)
			}
			if _, err := ParseClassicRequest(requestDER); !errors.Is(err, ErrX509Variant) {
				t.Fatalf("composite request admitted as classic parser: %v", err)
			}
			if _, err := ParseCompositeRequest(classicRequest, profile, limits); !errors.Is(err, ErrX509Variant) {
				t.Fatalf("classic request admitted as composite: %v", err)
			}
			wrongProfile := composite.MLDSA44Ed25519
			if profile == wrongProfile {
				wrongProfile = composite.MLDSA65P256
			}
			if _, err := ParseCompositeCertificate(certificateDER, wrongProfile, limits); !errors.Is(err, ErrX509Variant) {
				t.Fatalf("wrong certificate profile admitted: %v", err)
			}
			if _, err := ParseCompositeRequest(requestDER, wrongProfile, limits); !errors.Is(err, ErrX509Variant) {
				t.Fatalf("wrong CSR profile admitted: %v", err)
			}
			tampered := bytes.Clone(requestDER)
			tampered[len(tampered)-1] ^= 1
			if _, err := ParseCompositeRequest(tampered, profile, limits); !errors.Is(err, ErrX509Variant) {
				t.Fatalf("tampered CSR signature admitted: %v", err)
			}
		})
	}
}

func TestX509VariantCompositeMalformedDERRefusal(t *testing.T) {
	limits := composite.DERLimits{
		MaxBytes:    1024,
		MaxDepth:    8,
		MaxElements: 32,
	}
	requireCompositeDERRefusal(t, nil, composite.MLDSA44Ed25519, limits)
	requireCompositeDERRefusal(t, []byte{0x30, 0x02, 0x01}, composite.MLDSA44Ed25519, limits)
}

func requireCompositeDERRefusal(t *testing.T, der []byte, profile composite.Profile, limits composite.DERLimits) {
	t.Helper()
	certificate, err := ParseCompositeCertificate(der, profile, limits)
	if !errors.Is(err, ErrX509Variant) || !errors.Is(err, composite.ErrDER) {
		t.Fatalf("expected variant and DER errors, got %v", err)
	}
	if certificate.variant != nil || len(certificate.RawDER()) != 0 {
		t.Fatal("rejected certificate retained a variant or DER")
	}
}

func profileNameForTest(profile composite.Profile) string {
	name, _ := profile.Name()
	return name
}
