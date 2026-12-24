package authority

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCompositeProofDeadline(t *testing.T) {
	if softKMSProofTimeout != 300*time.Second {
		t.Fatal("unexpected software signing budget")
	}
	if err := checkCompositeProofDeadline(time.Now(), softKMSProofTimeout, nil); err != nil {
		t.Fatal(err)
	}
	if err := checkCompositeProofDeadline(time.Now().Add(-softKMSProofTimeout), softKMSProofTimeout, nil); err == nil {
		t.Fatal("late proof accepted")
	}
	if err := checkCompositeProofDeadline(time.Now(), softKMSProofTimeout, composite.ErrSignature); err != composite.ErrSignature {
		t.Fatal("proof failure suppressed")
	}
}

func TestLoadCompositeIssuer(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite issuer requires Go 1.27")
	}
	for _, profile := range composite.Profiles() {
		if !profile.Available() {
			continue
		}
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				t.Fatal(err)
			}
			defer clear(password)
			rootKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			rootPublic, err := rootKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			caTemplate := func(serial int64, name string) *x509.Certificate {
				return &x509.Certificate{
					SerialNumber: big.NewInt(serial),
					Subject:      pkix.Name{CommonName: name},
					NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
					IsCA: true, BasicConstraintsValid: true,
					KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				}
			}
			rootDER, err := composite.CreateCertificate(caTemplate(1, "root"), nil, rootPublic, rootKey, issuerDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			rootCert, err := composite.ParseCertificate(rootDER, issuerDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			testIssuerActivationProof(t, rootCert, rootKey)
			dir := t.TempDir()
			rootPath := filepath.Join(dir, "root.crt")
			issuerPath := filepath.Join(dir, "issuer.crt")
			keyPath := filepath.Join(dir, "issuer.key")
			writeCert := func(path string, der []byte) {
				t.Helper()
				if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
					Type: "CERTIFICATE", Bytes: der,
				}), 0600); err != nil {
					t.Fatal(err)
				}
			}
			writeCert(rootPath, rootDER)
			spki, err := localkey.CreateEncrypted(keyPath, profile, password)
			if err != nil {
				t.Fatal(err)
			}
			issuerKey, err := localkey.OpenEncrypted(keyPath, profile, spki, password)
			if err != nil {
				t.Fatal(err)
			}
			issuerDER, err := composite.CreateCertificateFromIssuer(
				caTemplate(2, "issuer"), rootCert, issuerKey.PublicKey(), rootKey, issuerDERLimits,
			)
			if err != nil {
				t.Fatal(err)
			}
			writeCert(issuerPath, issuerDER)
			cfg := &config.Config{
				Root: []string{rootPath}, IntermediateCert: issuerPath, IntermediateKey: keyPath,
			}
			chain, signer, err := loadCompositeIssuer(cfg, password, profile)
			if err != nil || signer == nil || len(chain) != 1 || !bytes.Equal(chain[0].RawDER(), issuerDER) {
				t.Fatalf("composite issuer binding: %v", err)
			}
			// A perfectly valid local issuer must never serve as fallback
			// when configuration explicitly selects the software manager.
			selected := *cfg
			selected.KMS = &apiv1.Options{Type: apiv1.SoftKMS}
			manager, err := softkms.New(t.Context(), *selected.KMS)
			if err != nil {
				t.Fatal(err)
			}
			defer manager.Close()
			if _, _, err := loadCompositeIssuer(&selected, password, profile, manager); err == nil {
				t.Fatal("explicit SoftKMS selection fell back to local key")
			}
			selected.IntermediateKey, err = softkms.CompositeReference(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := loadCompositeIssuer(&selected, password, profile); err == nil {
				t.Fatal("absent manager accepted")
			}
			if _, _, err := loadCompositeIssuer(&selected, password, profile, manager); err == nil {
				t.Fatal("local object accepted as SoftKMS issuer")
			}
			selected.KMS = nil
			if _, _, err := loadCompositeIssuer(&selected, password, profile, manager); err == nil {
				t.Fatal("provider reference accepted as local issuer")
			}
			if profile == composite.MLDSA44Ed25519 {
				largeTemplate := caTemplate(7, "issuer")
				largeTemplate.ExtraExtensions = []pkix.Extension{{
					Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 7},
					Value: bytes.Repeat([]byte{1}, composite.MaxTransportChainDERBytes-len(issuerDER)-256),
				}}
				largeIssuerDER, err := composite.CreateCertificateFromIssuer(
					largeTemplate, rootCert, issuerKey.PublicKey(), rootKey, issuerDERLimits,
				)
				if err != nil {
					t.Fatal(err)
				}
				crlf := bytes.ReplaceAll(pem.EncodeToMemory(&pem.Block{
					Type: "CERTIFICATE", Bytes: largeIssuerDER,
				}), []byte("\n"), []byte("\r\n"))
				if err := os.WriteFile(issuerPath, crlf, 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := readCompositeCertificateBundle(issuerPath); err != nil {
					t.Fatalf("large CRLF issuer PEM rejected before headroom check: %v", err)
				}
				if _, _, err := loadCompositeIssuer(cfg, password, profile); err == nil ||
					!strings.Contains(err.Error(), "leaves insufficient room for a leaf") {
					t.Fatalf("issuer without room for a leaf: %v", err)
				}
				writeCert(issuerPath, issuerDER)
			}
			projections, err := compositeConstraintCertificates(chain)
			if err != nil || len(projections) != 1 ||
				!bytes.Equal(projections[0].Raw, issuerDER) || !projections[0].IsCA {
				t.Fatalf("issuer metadata for name constraints: %v", err)
			}
			if _, err := compositeConstraintCertificates(nil); err == nil {
				t.Fatal("absent issuer metadata accepted")
			}
			wrong := make([]byte, len(password))
			if _, err := rand.Read(wrong); err != nil {
				t.Fatal(err)
			}
			defer clear(wrong)
			if _, _, err := loadCompositeIssuer(cfg, wrong, profile); err == nil {
				t.Fatal("wrong issuer password accepted")
			}
			cfg.Root = []string{issuerPath}
			if _, _, err := loadCompositeIssuer(cfg, password, profile); err == nil {
				t.Fatal("non-root issuer accepted as trust anchor")
			}
			cfg.Root = []string{rootPath}
			expiredRootTemplate := caTemplate(4, "root")
			expiredRootTemplate.NotBefore = now.Add(-2 * time.Hour)
			expiredRootTemplate.NotAfter = now.Add(-time.Hour)
			expiredRootDER, err := composite.CreateCertificate(
				expiredRootTemplate, nil, rootPublic, rootKey, issuerDERLimits,
			)
			if err != nil {
				t.Fatal(err)
			}
			writeCert(rootPath, expiredRootDER)
			if _, _, err := loadCompositeIssuer(cfg, password, profile); err == nil {
				t.Fatal("expired composite root accepted")
			}
			limitedRootTemplate := caTemplate(5, "root")
			limitedRootTemplate.MaxPathLenZero = true
			limitedRootDER, err := composite.CreateCertificate(
				limitedRootTemplate, nil, rootPublic, rootKey, issuerDERLimits,
			)
			if err != nil {
				t.Fatal(err)
			}
			writeCert(rootPath, limitedRootDER)
			if _, _, err := loadCompositeIssuer(cfg, password, profile); err == nil {
				t.Fatal("root path length zero accepted an intermediate")
			}
			writeCert(rootPath, rootDER)
			expiredIssuerTemplate := caTemplate(6, "issuer")
			expiredIssuerTemplate.NotBefore = now.Add(-2 * time.Hour)
			expiredIssuerTemplate.NotAfter = now.Add(-time.Hour)
			expiredIssuerDER, err := composite.CreateCertificateFromIssuer(
				expiredIssuerTemplate, rootCert, issuerKey.PublicKey(), rootKey, issuerDERLimits,
			)
			if err != nil {
				t.Fatal(err)
			}
			writeCert(issuerPath, expiredIssuerDER)
			if _, _, err := loadCompositeIssuer(cfg, password, profile); err == nil {
				t.Fatal("expired composite issuer accepted")
			}
			writeCert(issuerPath, issuerDER)
			leafTemplate := caTemplate(3, "not a CA")
			leafTemplate.IsCA = false
			leafTemplate.KeyUsage = x509.KeyUsageDigitalSignature
			leafDER, err := composite.CreateCertificateFromIssuer(
				leafTemplate, rootCert, issuerKey.PublicKey(), rootKey, issuerDERLimits,
			)
			if err != nil {
				t.Fatal(err)
			}
			writeCert(issuerPath, leafDER)
			if _, _, err := loadCompositeIssuer(cfg, password, profile); err == nil {
				t.Fatal("non-CA issuer accepted")
			}
		})
	}
}
