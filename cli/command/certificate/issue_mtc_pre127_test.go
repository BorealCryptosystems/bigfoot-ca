// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package certificate

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/urfave/cli"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestIssueMTCRefusesUnavailableToolchainBeforeNetwork(t *testing.T) {
	output := filepath.Join(t.TempDir(), "order.json")
	set := flag.NewFlagSet("issue-mtc", flag.ContinueOnError)
	set.String("root", "unavailable-root.pem", "")
	if err := set.Parse([]string{
		"https://ca.example.test/acme/mtc/directory",
		"unavailable-key.json", "unavailable-request.der", output,
	}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := issueMTCAction(ctx); !errors.Is(err,
		mtccert.ErrToolchainUnavailable) {
		t.Fatalf("unavailable toolchain was not refused: %v", err)
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("unavailable toolchain created an order receipt: %v", err)
	}
}
