//go:build go1.27

package utils

import (
	"flag"
	"testing"

	"github.com/urfave/cli"
)

func TestGetCompositeKeyDetailsFromCLI(t *testing.T) {
	for _, profile := range []string{
		"id-MLDSA44-Ed25519-SHA512", "id-MLDSA65-ECDSA-P256-SHA512", "id-MLDSA87-ECDSA-P384-SHA512",
	} {
		t.Run(profile, func(t *testing.T) {
			set := flag.NewFlagSet("composite", flag.ContinueOnError)
			set.String("kty", "EC", "")
			set.String("curve", "", "")
			set.Int("size", 0, "")
			if err := set.Parse([]string{"--kty=" + profile}); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			kty, _, _, err := GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size")
			if err != nil || kty != profile {
				t.Fatalf("composite key rejected: %q, %v", kty, err)
			}
			if err := ctx.Set("curve", "P-256"); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size"); err == nil {
				t.Fatal("ambiguous composite curve accepted")
			}
		})
	}
}
