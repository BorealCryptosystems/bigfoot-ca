// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestRevokeMTCRefusesInvalidReasonBeforeNetwork(t *testing.T) {
	dir := t.TempDir()
	set := flag.NewFlagSet("revoke-mtc", flag.ContinueOnError)
	set.String("root", filepath.Join(dir, "root.pem"), "")
	set.String("trust-policy", filepath.Join(dir, "trust.json"), "")
	set.String("password-file", "", "")
	set.Int("reason", 7, "")
	set.Int64("max-policy-bytes", mtcDefaultPolicyMaxBytes, "")
	set.Int64("max-account-key-bytes", mtcDefaultAccountKeyMaxBytes, "")
	set.Int64("max-input-bytes", 0, "")
	if err := set.Parse([]string{
		"https://ca.example.test/acme/directory",
		"https://ca.example.test/acme/account/1",
		filepath.Join(dir, "account.jwk"),
		filepath.Join(dir, "certificate.pem"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := revokeMTCAction(cli.NewContext(cli.NewApp(), set, nil)); err == nil {
		t.Fatal("invalid revocation reason was accepted")
	}
}

func TestRevokeMTCRejectsInvalidTrustBeforeNetwork(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "invalid-trust.json")
	if err := os.WriteFile(policy, []byte(`{"formatVersion":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("revoke-mtc", flag.ContinueOnError)
	set.String("root", filepath.Join(dir, "missing-root.pem"), "")
	set.String("trust-policy", policy, "")
	set.Int("reason", -1, "")
	set.Int64("max-policy-bytes", mtcDefaultPolicyMaxBytes, "")
	set.Int64("max-account-key-bytes", mtcDefaultAccountKeyMaxBytes, "")
	set.Int64("max-input-bytes", 0, "")
	if err := set.Parse([]string{
		"https://ca.example.test/acme/directory",
		"https://ca.example.test/acme/account/1",
		filepath.Join(dir, "missing-key.jwk"),
		filepath.Join(dir, "missing-certificate.pem"),
	}); err != nil {
		t.Fatal(err)
	}
	err := revokeMTCAction(cli.NewContext(cli.NewApp(), set, nil))
	if err == nil || !strings.Contains(err.Error(), "trust policy") {
		t.Fatalf("invalid independent policy did not fail before file or network access: %v", err)
	}
}
