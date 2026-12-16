// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"flag"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestOAuthRequiresClientIDBeforeNetwork(t *testing.T) {
	for _, test := range []struct {
		name    string
		flow    string
		blankID bool
	}{
		{name: "loopback"},
		{name: "device", flow: "device"},
		{name: "blank-client-id", blankID: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			set := flag.NewFlagSet("oauth", flag.ContinueOnError)
			set.String("provider", "google", "")
			set.String("console-flow", "", "")
			set.String("client-id", "", "")
			if test.flow != "" {
				if err := set.Set("console-flow", test.flow); err != nil {
					t.Fatal(err)
				}
			}
			if test.blankID {
				if err := set.Set("client-id", ""); err != nil {
					t.Fatal(err)
				}
			}

			err := oauthCmd(cli.NewContext(cli.NewApp(), set, nil))
			if err == nil || !strings.Contains(err.Error(), "client-id") {
				t.Fatalf("missing client ID: got %v", err)
			}
		})
	}
}
