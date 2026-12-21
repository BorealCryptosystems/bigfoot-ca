//go:build go1.27

package pki

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

func TestPKIMLDSACAKeys(t *testing.T) {
	cases := []struct {
		profile   string
		signature x509.SignatureAlgorithm
	}{
		{"ML-DSA-44", x509.MLDSA44},
		{"ML-DSA-65", x509.MLDSA65},
		{"ML-DSA-87", x509.MLDSA87},
	}
	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			p, err := New(apiv1.Options{
				Type: apiv1.SoftCAS, IsCreator: true,
			}, WithHelm(), WithX509Profile(tc.profile),
				WithAddress("127.0.0.1:9000"),
				WithACMEAddress("127.0.0.1:9001"),
				WithACMEPublicURL("https://127.0.0.1:9001"))
			if err != nil {
				t.Fatal(err)
			}
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				t.Fatal(err)
			}
			root, err := p.GenerateRootCertificate("test", "test", "test", password)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.GenerateIntermediateCertificate("test", "test", "test", root, password); err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(p.Files[p.Intermediate])
			if block == nil {
				t.Fatal("intermediate certificate PEM is absent")
			}
			intermediate, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			for _, cert := range []*x509.Certificate{root.Certificate, intermediate} {
				if cert.SignatureAlgorithm != tc.signature || cert.PublicKeyAlgorithm != x509.MLDSA {
					t.Fatalf("unexpected CA algorithm: signature %v, public %v", cert.SignatureAlgorithm, cert.PublicKeyAlgorithm)
				}
				if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
					t.Fatal("CA constraints or usages are absent")
				}
			}
			if err := root.Certificate.CheckSignatureFrom(root.Certificate); err != nil {
				t.Fatalf("root signature: %v", err)
			}
			if err := intermediate.CheckSignatureFrom(root.Certificate); err != nil {
				t.Fatalf("intermediate signature: %v", err)
			}
			if err := p.GenerateKeyPairs(password); err != nil {
				t.Fatal(err)
			}
			cfg, err := p.GenerateConfig()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AuthorityConfig.X509Profile != tc.profile {
				t.Fatalf("saved X.509 profile = %q", cfg.AuthorityConfig.X509Profile)
			}
		})
	}
}

func TestPKIMLDSAProfileRefusals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile string
		options []Option
		code    string
	}{
		{
			name: "unknown", profile: "ML-DSA-00",
			code: capability.UnknownProfileCode,
		},
		{
			name: "external provider", profile: "ML-DSA-44",
			options: []Option{WithKMS("awskms")},
			code:    capability.ProviderUnknownCode,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := append([]Option{WithHelm(), WithX509Profile(tc.profile)}, tc.options...)
			p, err := New(apiv1.Options{
				Type: apiv1.SoftCAS, IsCreator: true,
			}, options...)
			if err != nil {
				t.Fatal(err)
			}
			_, err = p.GenerateRootCertificate("test", "test", "test", nil)
			var capabilityErr *capability.Error
			if !errors.As(err, &capabilityErr) || capabilityErr.Code != tc.code {
				t.Fatalf("root refusal = %v, want code %s", err, tc.code)
			}
			if len(p.Files) != 0 {
				t.Fatal("rejected profile produced files")
			}
		})
	}
}

func TestPKIClassicCAKeyDefault(t *testing.T) {
	p, err := New(apiv1.Options{
		Type: apiv1.SoftCAS, IsCreator: true,
	}, WithHelm())
	if err != nil {
		t.Fatal(err)
	}
	root, err := p.GenerateRootCertificate("test", "test", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if root.Certificate.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("classic root algorithm = %v", root.Certificate.PublicKeyAlgorithm)
	}
}

func TestPKIMLDSARejectsTypedNilKeyManager(t *testing.T) {
	p, err := New(apiv1.Options{
		Type: apiv1.SoftCAS, IsCreator: true,
		KeyManager: (*softkms.SoftKMS)(nil),
	}, WithHelm(), WithX509Profile("ML-DSA-44"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.GenerateRootCertificate("test", "test", "test", nil)
	var capabilityErr *capability.Error
	if !errors.As(err, &capabilityErr) || capabilityErr.Code != capability.ProviderUnknownCode {
		t.Fatalf("typed nil manager refusal = %v", err)
	}
	if len(p.Files) != 0 {
		t.Fatal("rejected manager produced files")
	}
}

func TestPKIMLDSAExplicitSoftwareProvider(t *testing.T) {
	p, err := New(apiv1.Options{
		Type: apiv1.SoftCAS, IsCreator: true,
	}, WithHelm(), WithKMS("softkms"), WithX509Profile("ML-DSA-44"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.GenerateRootCertificate("test", "test", "test", nil); err != nil {
		t.Fatalf("explicit software provider: %v", err)
	}
}

func TestPKIMLDSARejectsWrongParent(t *testing.T) {
	newPKI := func(profile string) *PKI {
		t.Helper()
		p, err := New(apiv1.Options{
			Type: apiv1.SoftCAS, IsCreator: true,
		}, WithHelm(), WithX509Profile(profile))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	issuer := newPKI("ML-DSA-44")
	otherSet := newPKI("ML-DSA-65")
	otherKey := newPKI("ML-DSA-44")
	root, err := issuer.GenerateRootCertificate("test", "test", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongSet, err := otherSet.GenerateRootCertificate("test", "test", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.GenerateIntermediateCertificate("test", "test", "test", wrongSet, nil); err == nil {
		t.Fatal("different ML-DSA parent set was accepted")
	}
	if _, ok := issuer.Files[issuer.Intermediate]; ok {
		t.Fatal("rejected intermediate was stored")
	}
	wrongKey, err := otherKey.GenerateRootCertificate("test", "test", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	root.Signer = wrongKey.Signer
	if err := issuer.GenerateIntermediateCertificate("test", "test", "test", root, nil); err == nil {
		t.Fatal("parent signer substitution was accepted")
	}
	if _, ok := issuer.Files[issuer.Intermediate]; ok {
		t.Fatal("rejected intermediate was stored")
	}
}
