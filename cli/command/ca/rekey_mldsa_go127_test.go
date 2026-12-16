//go:build go1.27

package ca

import (
	"crypto/mldsa"
	"crypto/x509"
	"flag"
	"testing"

	"github.com/urfave/cli"
)

func TestRekeyMLDSAKeySelectionAndBinding(t *testing.T) {
	sets := []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
	for i, params := range sets {
		t.Run(params.String(), func(t *testing.T) {
			oldKey, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			newKey, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			wrongKey, err := mldsa.GenerateKey(sets[(i+1)%len(sets)])
			if err != nil {
				t.Fatal(err)
			}
			leaf := &x509.Certificate{PublicKey: oldKey.Public()}
			ctx := rekeyKeyTypeContext(t, "", false)
			keyType, err := selectRekeyMLDSAKeyType(ctx, leaf)
			if err != nil || keyType != params.String() {
				t.Fatalf("implicit key type = %q, %v; want %q", keyType, err, params.String())
			}
			ctx = rekeyKeyTypeContext(t, params.String(), true)
			if keyType, err = selectRekeyMLDSAKeyType(ctx, leaf); err != nil || keyType != params.String() {
				t.Fatalf("matching explicit key type = %q, %v", keyType, err)
			}
			ctx = rekeyKeyTypeContext(t, sets[(i+1)%len(sets)].String(), true)
			if _, err := selectRekeyMLDSAKeyType(ctx, leaf); err == nil {
				t.Fatal("mismatched explicit key type accepted")
			}
			for _, option := range []string{"curve", "size"} {
				ctx = rekeyKeyTypeContext(t, "", false)
				if err := ctx.Set(option, "1"); err != nil {
					t.Fatal(err)
				}
				if _, err := selectRekeyMLDSAKeyType(ctx, leaf); err == nil {
					t.Fatalf("explicit %s accepted for ML-DSA rekey", option)
				}
			}
			if err := validateRekeyMLDSAExistingSigner(leaf, oldKey); err != nil {
				t.Fatal(err)
			}
			if err := validateRekeyMLDSAExistingSigner(leaf, newKey); err == nil {
				t.Fatal("mismatched existing private key accepted")
			}
			if err := validateRekeyMLDSASigner(leaf, newKey); err != nil {
				t.Fatal(err)
			}
			if err := validateRekeyMLDSASigner(leaf, oldKey); err == nil {
				t.Fatal("unchanged key accepted for rekey")
			}
			if err := validateRekeyMLDSASigner(leaf, wrongKey); err == nil {
				t.Fatal("wrong parameter set accepted for new key")
			}
		})
	}
	classic := &x509.Certificate{}
	if keyType, err := selectRekeyMLDSAKeyType(rekeyKeyTypeContext(t, "EC", true), classic); err != nil || keyType != "" {
		t.Fatalf("classic key type changed: %q, %v", keyType, err)
	}
}

func rekeyKeyTypeContext(t *testing.T, keyType string, explicit bool) *cli.Context {
	t.Helper()
	flags := flag.NewFlagSet("rekey-test", flag.ContinueOnError)
	flags.String("kty", "", "")
	flags.String("curve", "", "")
	flags.Int("size", 0, "")
	if explicit {
		if err := flags.Set("kty", keyType); err != nil {
			t.Fatal(err)
		}
	}
	return cli.NewContext(&cli.App{}, flags, nil)
}
