//go:build go1.27

package authority

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/awskms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/cloudkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func issuerTestCertificate(t *testing.T, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "issuer"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	cert, err := x509util.CreateCertificate(template, template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func issuerTestManager(t *testing.T) *softkms.SoftKMS {
	t.Helper()
	manager, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	return manager
}

func issuerTestKey(t *testing.T, manager *softkms.SoftKMS, algorithm apiv1.SignatureAlgorithm) (crypto.Signer, string) {
	t.Helper()
	response, err := manager.CreateKey(&apiv1.CreateKeyRequest{SignatureAlgorithm: algorithm})
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := response.PrivateKey.(crypto.Signer)
	if !ok {
		t.Fatal("software KMS did not return a signer")
	}
	path := filepath.Join(t.TempDir(), "issuer-key.pem")
	if _, err := pemutil.Serialize(response.PrivateKey,
		pemutil.WithPKCS8(true), pemutil.ToFile(path, 0o600)); err != nil {
		t.Fatal(err)
	}
	return signer, path
}

func TestLoadMLDSAIssuerSigner(t *testing.T) {
	for _, tc := range []struct {
		profile   string
		algorithm apiv1.SignatureAlgorithm
	}{
		{"ML-DSA-44", apiv1.MLDSA44},
		{"ML-DSA-65", apiv1.MLDSA65},
		{"ML-DSA-87", apiv1.MLDSA87},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			manager := issuerTestManager(t)
			key, path := issuerTestKey(t, manager, tc.algorithm)
			cert := issuerTestCertificate(t, key)
			meter := noopMeter{}
			a := &Authority{
				config: &config.Config{
					IntermediateKey: path,
					AuthorityConfig: &config.AuthConfig{X509Profile: tc.profile},
				},
				keyManager: newInstrumentedKeyManager(manager, meter),
				meter:      meter,
			}
			loaded, err := a.loadIssuerSigner(cert)
			if err != nil {
				t.Fatal(err)
			}
			if err := keyutil.VerifyPair(cert.PublicKey, loaded); err != nil {
				t.Fatal(err)
			}
			message := []byte("issuer-signature-check")
			signature, err := loaded.Sign(rand.Reader, message, crypto.Hash(0))
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(cert.PublicKey.(*mldsa.PublicKey), message, signature, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLoadMLDSAIssuerSignerRefusals(t *testing.T) {
	manager := issuerTestManager(t)
	key, path := issuerTestKey(t, manager, apiv1.MLDSA44)
	cert := issuerTestCertificate(t, key)
	wrongKey, wrongPath := issuerTestKey(t, manager, apiv1.MLDSA44)
	if keyutil.Equal(cert.PublicKey, wrongKey.Public()) {
		t.Fatal("independent keys unexpectedly match")
	}
	meter := noopMeter{}
	newAuthority := func(profile, keyPath string, keyManager kms.KeyManager) *Authority {
		return &Authority{
			config: &config.Config{
				IntermediateKey: keyPath,
				AuthorityConfig: &config.AuthConfig{X509Profile: profile},
			},
			keyManager: newInstrumentedKeyManager(keyManager, meter),
			meter:      meter,
		}
	}
	for _, profile := range []string{"", "classic", "ML-DSA-65"} {
		a := newAuthority(profile, filepath.Join(t.TempDir(), "absent.pem"), manager)
		if signer, err := a.loadIssuerSigner(cert); signer != nil || err == nil {
			t.Fatalf("profile %q accepted an incompatible issuer", profile)
		}
	}
	if signer, err := newAuthority("ML-DSA-44", wrongPath, manager).loadIssuerSigner(cert); signer != nil || err == nil {
		t.Fatal("substituted issuer key was accepted")
	}
	if signer, err := newAuthority("ML-DSA-44", path, manager).loadIssuerSigner(nil); signer != nil || err == nil {
		t.Fatal("absent issuer certificate was accepted")
	}
	for _, provider := range []struct {
		name    string
		manager kms.KeyManager
	}{
		{"aws", &awskms.KMS{}},
		{"cloud", &cloudkms.CloudKMS{}},
	} {
		t.Run(provider.name, func(t *testing.T) {
			a := newAuthority("ML-DSA-44", path, provider.manager)
			signer, err := a.loadIssuerSigner(cert)
			var capabilityErr *capability.Error
			if signer != nil || !errors.As(err, &capabilityErr) ||
				capabilityErr.Code != capability.ProviderUnknownCode {
				t.Fatalf("external provider refusal = %v", err)
			}
		})
	}
}

func TestInjectedMLDSAIssuerRequiresQualifiedPath(t *testing.T) {
	manager := issuerTestManager(t)
	key, _ := issuerTestKey(t, manager, apiv1.MLDSA44)
	cert := issuerTestCertificate(t, key)
	for _, tc := range []struct {
		profile string
		code    string
	}{
		{"ML-DSA-44", capability.ProviderUnknownCode},
		{"classic", capability.InvalidProfileCode},
		{"", capability.InvalidProfileCode},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			cfg := &config.Config{
				SkipValidation:  true,
				AuthorityConfig: &config.AuthConfig{X509Profile: tc.profile},
			}
			_, err := NewEmbedded(WithConfig(cfg), WithX509Signer(cert, key))
			var capabilityErr *capability.Error
			if !errors.As(err, &capabilityErr) || capabilityErr.Code != tc.code {
				t.Fatalf("injected issuer refusal = %v, want %s", err, tc.code)
			}
		})
	}
}
