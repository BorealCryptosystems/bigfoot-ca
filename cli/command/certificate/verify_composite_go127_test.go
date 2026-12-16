//go:build go1.27

package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestVerifyCompositeCLI(t *testing.T) {
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			folder := t.TempDir()
			now := time.Now().UTC().Truncate(time.Second)
			rootKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			rootPublic, err := rootKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			rootDER, err := composite.CreateCertificate(&x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "test root"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(24 * time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, rootPublic, rootKey, inspectCompositeDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := composite.ParseCertificate(rootDER, inspectCompositeDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			leafKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			leafPublic, err := leafKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			leafDER, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: "service.example.test"},
				DNSNames:     []string{"service.example.test"},
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, root, leafPublic, rootKey, inspectCompositeDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(leafDER)
			if err != nil {
				t.Fatal(err)
			}
			rootPath := filepath.Join(folder, "root.pem")
			if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: rootDER,
			}), 0600); err != nil {
				t.Fatal(err)
			}
			flags := flag.NewFlagSet(name, flag.ContinueOnError)
			for _, key := range []string{"roots", "crl-file", "crl-endpoint", "host"} {
				flags.String(key, "", "")
			}
			for _, key := range []string{"verify-crl", "verify-ocsp", "insecure", "verbose"} {
				flags.Bool(key, false, "")
			}
			ctx := cli.NewContext(cli.NewApp(), flags, nil)
			if err := ctx.Set("roots", rootPath); err != nil {
				t.Fatal(err)
			}
			if handled, err := verifyCompositeIfSelected(ctx, leaf, nil); !handled || err != nil {
				t.Fatalf("valid path = %v, %v", handled, err)
			}
			if err := ctx.Set("host", "other.example.test"); err != nil {
				t.Fatal(err)
			}
			if handled, err := verifyCompositeIfSelected(ctx, leaf, nil); !handled || err == nil {
				t.Fatal("wrong host accepted")
			}
			if err := ctx.Set("host", "service.example.test"); err != nil {
				t.Fatal(err)
			}
			crlDER, err := composite.CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(1),
				ThisUpdate: now.Add(-time.Minute),
				NextUpdate: now.Add(time.Hour),
			}, root, rootKey, inspectCompositeDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			crlPath := filepath.Join(folder, "issuer.crl")
			if err := os.WriteFile(crlPath, crlDER, 0600); err != nil {
				t.Fatal(err)
			}
			if err := ctx.Set("verify-crl", "true"); err != nil {
				t.Fatal(err)
			}
			if err := ctx.Set("crl-file", crlPath); err != nil {
				t.Fatal(err)
			}
			if handled, err := verifyCompositeIfSelected(ctx, leaf, nil); !handled || err != nil {
				t.Fatalf("valid CRL = %v, %v", handled, err)
			}
			bad := append([]byte(nil), crlDER...)
			bad[len(bad)-1] ^= 1
			if err := os.WriteFile(crlPath, bad, 0600); err != nil {
				t.Fatal(err)
			}
			if handled, err := verifyCompositeIfSelected(ctx, leaf, nil); !handled || err == nil {
				t.Fatal("tampered CRL accepted")
			}
		})
	}
}
