//go:build go1.27

package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli"
)

func TestVerifyMLDSAInvalidRoots(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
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
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := flag.NewFlagSet("verify-ml-dsa", flag.ContinueOnError)
	flags.String("roots", "", "")
	missingRoots := filepath.Join(t.TempDir(), "missing.pem")
	if err := flags.Set("roots", missingRoots); err != nil {
		t.Fatal(err)
	}
	if err := flags.Parse([]string{certPath}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(&cli.App{}, flags, nil)
	if err := verifyAction(ctx); err == nil || !strings.Contains(err.Error(), "failure to load root certificate pool") {
		t.Fatalf("invalid selected trust anchor was not refused: %v", err)
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	classicKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	mixedDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, classicKey.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mixedDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAction(ctx); err == nil || !strings.Contains(err.Error(), "failure to load root certificate pool") {
		t.Fatalf("ML-DSA-signed classic subject ignored invalid trust anchor: %v", err)
	}
}
