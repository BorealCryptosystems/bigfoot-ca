//go:build go1.27

package ca

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/urfave/cli"
)

func TestInitCompositeProfiles(t *testing.T) {
	for _, p := range composite.Profiles() {
		name, err := p.Name()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			set := flag.NewFlagSet("init", flag.ContinueOnError)
			set.String("x509-profile", "", "")
			set.String("deployment-type", "", "")
			if err := set.Parse([]string{"--x509-profile=" + name}); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			got, err := initX509Profile(ctx)
			if !p.Available() {
				if err == nil || got != "" || ctx.IsSet("deployment-type") {
					t.Fatal("unavailable provider selected")
				}
				return
			}
			if err != nil || got != name || ctx.String("deployment-type") != "standalone" {
				t.Fatal("profile mismatch", got, err)
			}
		})
	}
}

func TestInitX509Profile(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		want       string
		deployment string
		wantError  string
	}{
		{name: "omitted"},
		{name: "composite root without issuer", args: []string{"--root-x509-profile=id-MLDSA44-Ed25519-SHA512"}, wantError: "requires explicit root and intermediate signing profiles"},
		{name: "composite root with imported root", args: []string{"--x509-profile=id-MLDSA65-ECDSA-P256-SHA512", "--root-x509-profile=id-MLDSA44-Ed25519-SHA512", "--root=anchor.crt"}, wantError: "both --root and --key"},
		{name: "KEM root", args: []string{"--x509-profile=id-MLDSA65-ECDSA-P256-SHA512", "--root-x509-profile=ML-KEM-768"}, wantError: "unknown X.509 profile"},
		{name: "classic to composite", args: []string{"--root-x509-profile=classic", "--x509-profile=id-MLDSA44-Ed25519-SHA512"}, want: "id-MLDSA44-Ed25519-SHA512", deployment: "standalone"},
		{name: "composite to ML-DSA", args: []string{"--root-x509-profile=id-MLDSA44-Ed25519-SHA512", "--x509-profile=ML-DSA-65"}, want: "ML-DSA-65", deployment: "standalone"},
		{name: "ML-DSA to classic", args: []string{"--root-x509-profile=ML-DSA-65", "--x509-profile=classic"}, want: "classic", deployment: "standalone"},
		{name: "mixed composite root", args: []string{"--x509-profile=id-MLDSA65-ECDSA-P256-SHA512", "--root-x509-profile=id-MLDSA44-Ed25519-SHA512"}, want: "id-MLDSA65-ECDSA-P256-SHA512", deployment: "standalone"},
		{name: "classic", args: []string{"--x509-profile=classic"}, want: "classic"},
		{name: "omitted PKCS11", args: []string{"--kms=pkcs11"}},
		{name: "classic PKCS11", args: []string{"--x509-profile=classic", "--kms=pkcs11"}, want: "classic"},
		{name: "44", args: []string{"--x509-profile=ML-DSA-44"}, want: "ML-DSA-44", deployment: "standalone"},
		{name: "65", args: []string{"--x509-profile=ML-DSA-65", "--deployment-type=standalone"}, want: "ML-DSA-65", deployment: "standalone"},
		{name: "87", args: []string{"--x509-profile=ML-DSA-87"}, want: "ML-DSA-87", deployment: "standalone"},
		{name: "composite44", args: []string{"--x509-profile=id-MLDSA44-Ed25519-SHA512"}, want: "id-MLDSA44-Ed25519-SHA512", deployment: "standalone"},
		{name: "composite65", args: []string{"--x509-profile=id-MLDSA65-ECDSA-P256-SHA512"}, want: "id-MLDSA65-ECDSA-P256-SHA512", deployment: "standalone"},
		{name: "composite87", args: []string{"--x509-profile=id-MLDSA87-ECDSA-P384-SHA512"}, want: "id-MLDSA87-ECDSA-P384-SHA512", deployment: "standalone"},
		{name: "explicit composite SoftKMS", args: []string{"--x509-profile=id-MLDSA44-Ed25519-SHA512", "--kms=softkms"}, want: "id-MLDSA44-Ed25519-SHA512", deployment: "standalone"},
		{name: "no SoftKMS profile", args: []string{"--kms=softkms"}, wantError: "requires a composite"},
		{name: "SoftKMS and imported root", args: []string{"--x509-profile=id-MLDSA44-Ed25519-SHA512", "--kms=softkms", "--root=ca.crt"}, wantError: "does not accept --root"},
		{name: "composite KMS", args: []string{"--x509-profile=id-MLDSA44-Ed25519-SHA512", "--kms=azurekms"}, wantError: "supported standalone key manager"},
		{name: "composite ACME", args: []string{"--x509-profile=id-MLDSA44-Ed25519-SHA512", "--acme"}, want: "id-MLDSA44-Ed25519-SHA512", deployment: "standalone"},
		{name: "empty", args: []string{"--x509-profile="}, wantError: "cannot be empty"},
		{name: "unknown", args: []string{"--x509-profile=ML-DSA-44 "}, wantError: "unknown X.509 profile"},
		{name: "linked", args: []string{"--x509-profile=ML-DSA-44", "--deployment-type=linked"}, wantError: "requires standalone deployment"},
		{name: "kms", args: []string{"--x509-profile=ML-DSA-44", "--kms=azurekms"}, wantError: "supported standalone key manager"},
		{name: "ra", args: []string{"--x509-profile=ML-DSA-44", "--ra=StepCAS"}, wantError: "supported standalone key manager"},
		{name: "no DB", args: []string{"--x509-profile=ML-DSA-44", "--no-db"}, wantError: "does not support"},
		{name: "SSH", args: []string{"--x509-profile=ML-DSA-44", "--ssh"}, wantError: "does not support"},
		{name: "ACME", args: []string{"--x509-profile=ML-DSA-44", "--acme"}, want: "ML-DSA-44", deployment: "standalone"},
		{name: "remote management", args: []string{"--x509-profile=ML-DSA-44", "--remote-management"}, wantError: "does not support"},
		{name: "Helm", args: []string{"--x509-profile=ML-DSA-44", "--helm"}, wantError: "does not support"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set := flag.NewFlagSet(tc.name, flag.ContinueOnError)
			set.String("x509-profile", "", "")
			set.String("root-x509-profile", "", "")
			set.String("root", "", "")
			set.String("key", "", "")
			set.String("deployment-type", "", "")
			set.String("kms", "", "")
			set.String("ra", "", "")
			for _, name := range []string{"no-db", "ssh", "acme", "remote-management", "helm"} {
				set.Bool(name, false, "")
			}
			if err := set.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			got, err := initX509Profile(ctx)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("error = %v, want %q", err, tc.wantError)
				}
				return
			}
			if err != nil || got != tc.want || ctx.String("deployment-type") != tc.deployment {
				t.Fatalf("profile = %q, deployment = %q, error = %v", got, ctx.String("deployment-type"), err)
			}
		})
	}
}

func TestInitMLDSAImportedRootBinding(t *testing.T) {
	sets := []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
	for i, params := range sets {
		t.Run(params.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "Imported root"},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateInitMLDSARoot(params.String(), certificate, key); err != nil {
				t.Fatal(err)
			}
			if err := validateInitMLDSARoot("classic", certificate, key); err == nil {
				t.Fatal("ML-DSA root accepted with classic profile")
			}
			if err := validateInitMLDSARoot("", certificate, key); err == nil {
				t.Fatal("ML-DSA root accepted without explicit profile")
			}
			if err := validateInitMLDSARoot(sets[(i+1)%len(sets)].String(), certificate, key); err == nil {
				t.Fatal("root of another ML-DSA set accepted")
			}
			otherKey, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateInitMLDSARoot(params.String(), certificate, otherKey); err == nil {
				t.Fatal("mismatched imported root key accepted")
			}
			invalid := *certificate
			invalid.IsCA = false
			if err := validateInitMLDSARoot(params.String(), &invalid, key); err == nil {
				t.Fatal("non-CA imported root accepted")
			}
		})
	}
}
