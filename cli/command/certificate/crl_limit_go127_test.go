//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"flag"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestCompositeCRLRetainsIndependentLimit(t *testing.T) {
	defaultFlags := flag.NewFlagSet("default", flag.ContinueOnError)
	defaultFlags.Int64("composite-max-bytes", 2*composite.GoHTTPHeaderBytes, "")
	defaultContext := cli.NewContext(cli.NewApp(), defaultFlags, nil)
	if got := compositeCRLLimit(defaultContext, 2*composite.GoHTTPHeaderBytes); got != composite.MaxCompositeCRLDERBytes {
		t.Fatalf("default CRL limit = %d", got)
	}
	customFlags := flag.NewFlagSet("custom", flag.ContinueOnError)
	customFlags.Int64("composite-max-bytes", 2*composite.GoHTTPHeaderBytes, "")
	if err := customFlags.Parse([]string{"--composite-max-bytes=1048576"}); err != nil {
		t.Fatal(err)
	}
	customContext := cli.NewContext(cli.NewApp(), customFlags, nil)
	if got := compositeCRLLimit(customContext, composite.GoHTTPHeaderBytes); got != composite.GoHTTPHeaderBytes {
		t.Fatalf("explicitly reduced CRL limit = %d", got)
	}
}
