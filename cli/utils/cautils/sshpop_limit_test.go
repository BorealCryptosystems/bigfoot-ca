// Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0.

package cautils

import (
	"flag"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestCompositeSSHPOPRejectsInvalidExplicitLimit(t *testing.T) {
	for _, value := range []int64{0, -1} {
		set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
		set.Int64("ssh-composite-certificate-limit", value, "")
		ctx := cli.NewContext(cli.NewApp(), set, nil)
		_, err := generateCompositeSSHPOPToken(ctx, nil, tokenAttrs{}, nil, "")
		if err == nil || !strings.Contains(err.Error(), "invalid SSH composite certificate limit") {
			t.Fatalf("limit %d: expected explicit refusal, got %v", value, err)
		}
	}
}
