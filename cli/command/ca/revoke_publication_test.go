// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
)

func assertRecordedRevocation(t *testing.T, ctx *cli.Context, serial string) {
	t.Helper()
	var output bytes.Buffer
	old := ctx.App.Writer
	ctx.App.Writer = &output
	defer func() { ctx.App.Writer = old }()
	if err := revokeCertificateAction(ctx); err != nil {
		t.Fatalf("revocation with real CA: %v", err)
	}
	if output.String() != "Revocation recorded for serial "+serial+". CRL publication: unknown.\n" {
		t.Fatal("revocation result omitted or misrepresented publication status")
	}
}

func TestRevocationRequiresConfirmedRecording(t *testing.T) {
	var output bytes.Buffer
	app := cli.NewApp()
	app.Writer = &output
	ctx := cli.NewContext(app, flag.NewFlagSet("revoke", flag.ContinueOnError), nil)
	for _, reply := range []*api.RevokeResponse{nil, {}, {Status: "OK"}, {Status: "untrusted reply"}} {
		err := reportRevocationResponse(ctx, "123", reply, nil)
		if err == nil || err.Error() != "revocation recording unconfirmed; CRL publication unknown" || output.Len() != 0 {
			t.Fatal("unconfirmed response printed success or echoed an untrusted status")
		}
	}
	if err := reportRevocationResponse(ctx, "123", &api.RevokeResponse{Status: "ok"}, nil); err != nil ||
		output.String() != "Revocation recorded for serial 123. CRL publication: unknown.\n" {
		t.Fatal("recording was not distinguished from CRL publication")
	}
	reader, writer := io.Pipe()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	app.Writer = writer
	if err := reportRevocationResponse(ctx, "123", &api.RevokeResponse{Status: "ok"}, nil); err == nil ||
		!strings.Contains(err.Error(), "revocation recorded but output failed; do not resubmit") || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("lost output obscures a recorded revocation")
	}
}

func TestRevocationRefusesUnboundFlags(t *testing.T) {
	for _, name := range []string{"acme", "acme-account-file", "acme-account-password-file", "check-crl"} {
		t.Run(name, func(t *testing.T) {
			for _, value := range []string{"", "example"} {
				set := flag.NewFlagSet("revoke", flag.ContinueOnError)
				arg := "--" + name
				if name == "check-crl" {
					set.Bool(name, false, "")
				} else {
					set.String(name, "", "")
					arg += "=" + value
				}
				if err := set.Parse([]string{arg, "123"}); err != nil {
					t.Fatal(err)
				}
				err := revokeCertificateAction(cli.NewContext(cli.NewApp(), set, nil))
				if err == nil || !strings.HasPrefix(err.Error(), "--"+name+" requires ") {
					t.Fatal("bare serial accepted flags requiring a certificate or took a different path")
				}
			}
		})
	}
}
