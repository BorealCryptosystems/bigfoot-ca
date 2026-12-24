// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

func TestRetrieveMTCRejectsInvalidTrustBeforeNetworkOrOutput(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "invalid-policy.json")
	output := filepath.Join(dir, "certificate.pem")
	if err := os.WriteFile(policy, []byte(`{"formatVersion":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("retrieve-mtc", flag.ContinueOnError)
	set.String("root", filepath.Join(dir, "tls-root.pem"), "")
	set.String("trust-policy", policy, "")
	set.String("password-file", "", "")
	set.Int64("max-policy-bytes", mtcDefaultPolicyMaxBytes, "")
	set.Int64("max-account-key-bytes", mtcDefaultAccountKeyMaxBytes, "")
	set.Int64("max-order-bytes", mtcDefaultOrderMaxBytes, "")
	set.Int64("max-input-bytes", 0, "")
	if err := set.Parse([]string{
		"https://ca.example.test/acme/provisioner/directory",
		"https://ca.example.test/acme/provisioner/account/id",
		filepath.Join(dir, "account-key.pem"),
		"https://ca.example.test/acme/provisioner/order/id",
		output,
	}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := retrieveMTCAction(ctx); err == nil {
		t.Fatal("invalid independent trust policy was accepted")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("unverified MTC output was created: %v", err)
	}
}

func TestRetrieveRelativeMTCRejectsMissingAlternativeWithoutOutput(t *testing.T) {
	output := filepath.Join(t.TempDir(), "relative.pem")
	err := retrieveRelativeMTCBundle(t.Context(), nil, ca.MTCBundle{}, 1,
		&relativeMTCReader{}, output)
	if err == nil {
		t.Fatal("landmark-relative retrieval accepted absent ACME alternative")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("unverified relative certificate was written: %v", err)
	}
}
