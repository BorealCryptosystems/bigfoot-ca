// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package certificate

import (
	"errors"
	"flag"
	"path/filepath"
	"testing"

	"github.com/urfave/cli"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestRevokeMTCRefusesUnavailableToolchainBeforeNetwork(t *testing.T) {
	dir := t.TempDir()
	set := flag.NewFlagSet("revoke-mtc", flag.ContinueOnError)
	set.String("root", filepath.Join(dir, "missing-root.pem"), "")
	set.String("trust-policy", filepath.Join(dir, "missing-policy.json"), "")
	if err := set.Parse([]string{
		"https://ca.example.test/acme/directory",
		"https://ca.example.test/acme/account/1",
		filepath.Join(dir, "missing-key.jwk"),
		filepath.Join(dir, "missing-certificate.pem"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := revokeMTCAction(cli.NewContext(cli.NewApp(), set, nil)); !errors.Is(err, mtccert.ErrToolchainUnavailable) {
		t.Fatalf("expected refusal before file or network access, got %v", err)
	}
}
