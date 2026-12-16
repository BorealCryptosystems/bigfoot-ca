//go:build go1.27

package certificate

import (
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestCreateCompositeCSRLocal(t *testing.T) {
	root := t.TempDir()
	password := filepath.Join(root, "password.txt")
	if err := os.WriteFile(password, []byte("test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("composite-csr", flag.ContinueOnError)
	set.String("kty", "", "")
	set.String("password-file", "", "")
	set.Bool("csr", false, "")
	if err := set.Parse([]string{
		"--kty=id-MLDSA44-Ed25519-SHA512", "--password-file=" + password,
		"--csr",
	}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	csrPath := filepath.Join(root, "request.csr")
	keyPath := filepath.Join(root, "request.key")
	if err := createCompositeCertificateRequest(ctx, "test.example.invalid", csrPath, keyPath); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(csrPath)
	if err != nil {
		t.Fatal(err)
	}
	block, trailing := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(trailing) != 0 {
		t.Fatal("invalid CSR PEM")
	}
	csr, err := composite.ParseCertificateRequest(block.Bytes, composite.DERLimits{
		MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
	})
	if err != nil || csr.VerifySignature(csr.SubjectPublicKey()) != nil {
		t.Fatal("invalid composite CSR signature")
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := ctx.Set("csr", "false"); err != nil {
		t.Fatal(err)
	}
	if err := createCompositeCertificateRequest(ctx, "test.example.invalid",
		filepath.Join(root, "rejected.csr"), filepath.Join(root, "rejected.key")); err == nil {
		t.Fatal("composite operation without --csr was accepted")
	}
}

func TestCreateCompositeCSRRefusesKeyOutput(t *testing.T) {
	root := t.TempDir()
	password := filepath.Join(root, "password.txt")
	if err := os.WriteFile(password, []byte("test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("composite-csr", flag.ContinueOnError)
	set.String("kty", "", "")
	set.String("password-file", "", "")
	set.Bool("csr", false, "")
	if err := set.Parse([]string{
		"--kty=id-MLDSA44-Ed25519-SHA512", "--password-file=" + password, "--csr",
	}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	keyPath := filepath.Join(root, "request.key")
	aliasPath := root + string(os.PathSeparator) + "." + string(os.PathSeparator) + "request.key"
	for _, csrPath := range []string{keyPath, aliasPath} {
		if err := createCompositeCertificateRequest(ctx, "test.example.invalid", csrPath, keyPath); err == nil ||
			!strings.Contains(err.Error(), "cannot overwrite the private key") {
			t.Fatalf("key output was not refused: %v", err)
		}
		if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
			t.Fatalf("private key was created before refusal: %v", err)
		}
	}
}
