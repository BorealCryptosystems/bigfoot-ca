//go:build !go1.27

package ca

import (
	"flag"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestInitX509ProfileUnavailable(t *testing.T) {
	for _, profile := range []string{
		"ML-DSA-44",
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
	} {
		set := flag.NewFlagSet("init", flag.ContinueOnError)
		set.String("x509-profile", "", "")
		if err := set.Parse([]string{"--x509-profile=" + profile}); err != nil {
			t.Fatal(err)
		}
		ctx := cli.NewContext(cli.NewApp(), set, nil)
		if _, err := initX509Profile(ctx); err == nil || !strings.Contains(err.Error(), "ML-DSA requires Go 1.27") {
			t.Fatalf("Go 1.26 did not refuse %s: %v", profile, err)
		}
	}
}
