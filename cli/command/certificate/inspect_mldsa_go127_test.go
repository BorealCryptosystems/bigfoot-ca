//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"flag"
	"math/big"
	"testing"
	"time"

	"github.com/urfave/cli"
)

func TestInspectMLDSAAlgorithmsJSON(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			issuerKey, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              x509.KeyUsageCertSign,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, issuerKey.Public(), issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			if err := inspectCertificates(inspectJSONContext(t), []*x509.Certificate{cert}, &output); err != nil {
				t.Fatal(err)
			}
			var inspected struct {
				SubjectKeyInfo struct {
					KeyAlgorithm inspectedAlgorithm `json:"key_algorithm"`
				} `json:"subject_key_info"`
				SignatureAlgorithm inspectedAlgorithm `json:"signature_algorithm"`
			}
			if err := json.Unmarshal(output.Bytes(), &inspected); err != nil {
				t.Fatal(err)
			}
			expected, err := inspectedMLDSA(params.String())
			if err != nil {
				t.Fatal(err)
			}
			if inspected.SubjectKeyInfo.KeyAlgorithm != expected || inspected.SignatureAlgorithm != expected {
				t.Fatalf("certificate algorithms: subject=%+v issuer=%+v; want %+v", inspected.SubjectKeyInfo.KeyAlgorithm, inspected.SignatureAlgorithm, expected)
			}

			csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}
			output.Reset()
			if err := inspectCertificateRequest(inspectJSONContext(t), csr, &output); err != nil {
				t.Fatal(err)
			}
			var inspectedCSR struct {
				PublicKeyAlgorithm inspectedAlgorithm
				SignatureAlgorithm inspectedAlgorithm
			}
			if err := json.Unmarshal(output.Bytes(), &inspectedCSR); err != nil {
				t.Fatal(err)
			}
			if inspectedCSR.PublicKeyAlgorithm != expected || inspectedCSR.SignatureAlgorithm != expected {
				t.Fatalf("CSR algorithms: subject=%+v signer=%+v; want %+v", inspectedCSR.PublicKeyAlgorithm, inspectedCSR.SignatureAlgorithm, expected)
			}

			classicKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template.SerialNumber = big.NewInt(2)
			mixedDER, err := x509.CreateCertificate(rand.Reader, template, cert, classicKey.Public(), issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			mixedCert, err := x509.ParseCertificate(mixedDER)
			if err != nil {
				t.Fatal(err)
			}
			output.Reset()
			if err := inspectCertificates(inspectJSONContext(t), []*x509.Certificate{mixedCert}, &output); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(output.Bytes(), &inspected); err != nil {
				t.Fatal(err)
			}
			if inspected.SubjectKeyInfo.KeyAlgorithm.Name != "ECDSA" || inspected.SignatureAlgorithm != expected {
				t.Fatalf("mixed certificate algorithms: subject=%+v issuer=%+v", inspected.SubjectKeyInfo.KeyAlgorithm, inspected.SignatureAlgorithm)
			}
		})
	}
}

func inspectJSONContext(t *testing.T) *cli.Context {
	t.Helper()
	flags := flag.NewFlagSet("inspect-test", flag.ContinueOnError)
	flags.String("format", "json", "")
	return cli.NewContext(&cli.App{}, flags, nil)
}
