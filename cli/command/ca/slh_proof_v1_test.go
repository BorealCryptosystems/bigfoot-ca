// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli"
)

func slhProofV1TestContext(t *testing.T, args ...string) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet("slh-proof", flag.ContinueOnError)
	set.String("authority-id", "", "")
	set.String("provisioner-id", "", "")
	set.Int64("slh-proof-max-jws-bytes", 0, "")
	set.Int64("slh-proof-max-csr-bytes", 0, "")
	set.Int64("slh-proof-max-certificate-bytes", 0, "")
	set.Int64("slh-proof-max-chain-bytes", 0, "")
	set.Int64("slh-proof-max-application-bytes", 0, "")
	set.Int("slh-proof-max-certificates", 0, "")
	set.Int64("slh-proof-max-body-bytes", 0, "")
	set.Int64("slh-proof-max-response-bytes", 0, "")
	set.Int64("slh-proof-max-header-bytes", 0, "")
	set.Duration("slh-proof-lifetime", 0, "")
	set.String("set-file", "", "")
	set.Var(new(cli.StringSlice), "set", "")
	if err := set.Parse(args); err != nil {
		t.Fatal(err)
	}
	return cli.NewContext(cli.NewApp(), set, nil)
}

func TestSLHProofV1TemplateDataRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "template.json")
	if err := os.WriteFile(path, make([]byte, 96<<10+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SLHProofV1TemplateData(slhProofV1TestContext(t,
		"--set-file="+path)); err == nil {
		t.Fatal("oversized SLH-DSA template file was read without refusal")
	}
}

func TestSLHProofV1PolicyFlags(t *testing.T) {
	defaults, err := slhProofV1Policy(slhProofV1TestContext(t))
	if err != nil || defaults.JWSBytes != 96<<10 ||
		defaults.ResponseBytes != 1<<20 || defaults.Lifetime != 120*time.Second {
		t.Fatalf("unexpected SLH-DSA defaults: %+v, %v", defaults, err)
	}
	configured, err := slhProofV1Policy(slhProofV1TestContext(t,
		"--slh-proof-max-jws-bytes=140000",
		"--slh-proof-max-csr-bytes=100000",
		"--slh-proof-max-certificates=3",
		"--slh-proof-max-response-bytes=2097152",
		"--slh-proof-lifetime=90s"))
	if err != nil || configured.JWSBytes != 140000 ||
		configured.CSRDERBytes != 100000 ||
		configured.MaxCertificates != 3 || configured.ResponseBytes != 2097152 ||
		configured.Lifetime != 90*time.Second {
		t.Fatalf("SLH-DSA overrides were lost: %+v, %v", configured, err)
	}
	for _, args := range [][]string{
		{"--slh-proof-max-body-bytes=0"},
		{"--slh-proof-max-certificate-bytes=-1"},
		{"--slh-proof-max-certificates=0"},
		{"--slh-proof-lifetime=500ms"},
	} {
		if _, err := slhProofV1Policy(slhProofV1TestContext(t, args...)); err == nil {
			t.Fatalf("invalid SLH-DSA limit accepted: %v", args)
		}
	}
}

func TestSLHRenewV1RequiresExplicitAuthorityAndProvisioner(t *testing.T) {
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = slhRenewV1(slhProofV1TestContext(t), "https://ca.example.invalid",
		[][]byte{{1}}, signer, 1<<20)
	if err == nil || !strings.Contains(err.Error(), "--authority-id") {
		t.Fatalf("missing authority/provisioner IDs were accepted: %v", err)
	}
}

func TestSLHRekeyV1RejectsCSRAboveDERLimit(t *testing.T) {
	ctx := slhProofV1TestContext(t,
		"--slh-proof-max-jws-bytes=100000")
	if _, err := slhRekeyV1(ctx, "https://ca.example.invalid",
		nil, nil, nil, 1<<20); err == nil {
		t.Fatal("empty SLH-DSA rekey CSR accepted")
	}
	if _, err := slhRekeyV1(ctx, "https://ca.example.invalid",
		nil, nil, make([]byte, 96<<10+1), 1<<20); err == nil {
		t.Fatal("oversized SLH-DSA rekey CSR accepted")
	}
}
