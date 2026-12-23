// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"flag"
	"testing"

	"github.com/urfave/cli"
)

func TestKEMOptionsRejectIgnoredFlags(t *testing.T) {
	for _, tc := range []struct {
		operation string
		option    string
	}{
		{"certificate", "ca-config"},
		{"certificate", "attestation-ca-insecure"},
		{"certificate", "kms"},
		{"certificate", "token"},
		{"certificate", "no-password"},
		{"certificate", "x5c-cert"},
		{"certificate", "set-file"},
		{"renew", "daemon"},
		{"renew", "mtls"},
		{"renew", "expires-in"},
		{"renew", "out-key"},
		{"renew", "provisioner-id"},
		{"rekey", "private-key"},
		{"rekey", "slh-proof-reference-only"},
		{"rekey", "offline"},
		{"rekey", "kty"},
		{"rekey", "curve"},
		{"rekey", "size"},
		{"rekey", "signal"},
	} {
		t.Run(tc.operation+"/"+tc.option, func(t *testing.T) {
			set := flag.NewFlagSet(tc.operation, flag.ContinueOnError)
			set.String(tc.option, "", "")
			if err := set.Parse([]string{"--" + tc.option + "=value"}); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			ctx.Command = cli.Command{Name: tc.operation, Flags: []cli.Flag{cli.StringFlag{Name: tc.option}}}
			if err := checkKEMOptions(ctx, tc.operation); err == nil {
				t.Fatal("inapplicable option accepted")
			}
		})
	}
}
