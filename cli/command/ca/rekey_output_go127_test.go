//go:build go1.27

package ca

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
)

func TestMLDSARenewRekeyResponseBinding(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			issuerKey, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			oldKey, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			newKey, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			issuerTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "Test issuer"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              x509.KeyUsageCertSign,
			}
			issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := x509.ParseCertificate(issuerDER)
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: "Test leaf"},
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
			}
			oldDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuer, oldKey.Public(), issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			oldCertificate, err := x509.ParseCertificate(oldDER)
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate.SerialNumber = big.NewInt(3)
			newDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuer, newKey.Public(), issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			newCertificate, err := x509.ParseCertificate(newDER)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(issuer)
			newResponse := &api.SignResponse{CertChainPEM: []api.Certificate{api.NewCertificate(newCertificate), api.NewCertificate(issuer)}}
			oldResponse := &api.SignResponse{CertChainPEM: []api.Certificate{api.NewCertificate(oldCertificate), api.NewCertificate(issuer)}}
			if _, err := validateMLDSAResponse(oldCertificate, roots, newResponse, newKey, "rekey"); err != nil {
				t.Fatal(err)
			}
			if _, err := validateMLDSAResponse(oldCertificate, roots, newResponse, oldKey, "rekey"); err == nil {
				t.Fatal("response with a different public key accepted")
			}
			if _, err := validateMLDSAResponse(oldCertificate, x509.NewCertPool(), newResponse, newKey, "rekey"); err == nil {
				t.Fatal("response without the selected anchor accepted")
			}

			certPath := filepath.Join(t.TempDir(), "cert.pem")
			keyPath := filepath.Join(filepath.Dir(certPath), "key.pem")
			newPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newDER})
			if handled, err := persistMLDSARekey(oldCertificate, roots, newResponse, newKey, certPath, keyPath, true, newPEM); !handled || err != nil {
				t.Fatalf("valid rekey refused: handled=%v err=%v", handled, err)
			}
			assertRekeyFile(t, certPath, newPEM)
			if handled, err := persistMLDSARenew(oldCertificate, roots, newResponse, oldKey, certPath, newPEM); !handled || err == nil {
				t.Fatal("renewal with changed public key accepted")
			}
			assertRekeyFile(t, certPath, newPEM)
			oldPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldDER})
			if handled, err := persistMLDSARenew(oldCertificate, roots, oldResponse, oldKey, filepath.Join(filepath.Dir(certPath), "renew.pem"), oldPEM); !handled || err != nil {
				t.Fatalf("valid renewal refused: handled=%v err=%v", handled, err)
			}
			if handled, err := persistMLDSARekey(oldCertificate, roots, oldResponse, oldKey, certPath, keyPath, true, oldPEM); !handled || err == nil {
				t.Fatal("rekey without changing the key accepted")
			}
			assertRekeyFile(t, certPath, newPEM)
		})
	}
}
