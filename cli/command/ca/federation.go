package ca

import (
	"context"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

type flowType int

const (
	rootsFlow flowType = iota
	federationFlow
	intermediatesFlow
)

func rootsCommand() cli.Command {
	return cli.Command{
		Name:   "roots",
		Action: command.ActionFunc(rootsAction),
		Usage:  "download all the root certificates",
		UsageText: `**bigfoot ca roots** [--pem] [<roots-file>]
[**--ca-url**=<uri>] [**--root**=<file>] [**--context**=<name>]`,
		Description: `**bigfoot ca roots** downloads a certificate bundle with all the root
certificates. The --pem flag requests /roots.pem instead of /roots. Both formats
produce PEM output. Verify each downloaded root independently before trusting it.

## POSITIONAL ARGUMENTS

<roots-file>
:  File to write all the root certificates (PEM format)

## EXAMPLES

Download the roots with flags set by <bigfoot ca bootstrap>:
'''
$ bigfoot ca roots roots.pem
'''

Download the roots with custom flags:
'''
$ bigfoot ca roots roots.pem \
    --ca-url https://ca.example.com \
    --root /path/to/root_ca.crt
'''

Print the roots using flags set by <bigfoot ca bootstrap>:
'''
$ bigfoot ca roots
'''`,
		Flags: []cli.Flag{
			flags.CaURL,
			flags.Force,
			flags.Root,
			flags.Context,
			cli.BoolFlag{Name: "pem", Usage: "Read /roots.pem instead of /roots."},
		},
	}
}

func intermediatesCommand() cli.Command {
	return cli.Command{
		Name:      "intermediates",
		Usage:     "verify the issuer chain against local CA roots and write it as PEM",
		UsageText: "bigfoot ca intermediates [--ca-url URL] [--root TLS-ROOT] --ca-root CA-ROOT [--pem] [output]",
		Flags: []cli.Flag{flags.CaURL, flags.Root, flags.Context, flags.Force,
			cli.StringFlag{Name: "ca-root", Usage: "Approved signing root bundle (required)."},
			cli.BoolFlag{Name: "pem", Usage: "Read /intermediates.pem instead of /intermediates."}},
		Action: command.ActionFunc(func(ctx *cli.Context) error { return rootsAndFederationFlow(ctx, intermediatesFlow) }),
	}
}

func federationCommand() cli.Command {
	return cli.Command{
		Name:   "federation",
		Action: command.ActionFunc(federationAction),
		Usage:  "download all the federated certificates",
		UsageText: `**bigfoot ca federation** [<federation-file>]
[**--ca-url**=<uri>] [**--root**=<file>] [**--context**=<name>]`,
		Description: `**bigfoot ca federation** downloads a certificate bundle with all the root
certificates in the federation. Verify each root independently before trusting it.

## POSITIONAL ARGUMENTS

<federation-file>
:  File to write federation certificates (PEM format)

## EXAMPLES

Download the federated roots with flags set by <bigfoot ca bootstrap>:
'''
$ bigfoot ca federation federation.pem
'''

Download the federated roots with custom flags:
'''
$ bigfoot ca federation federation.pem \
    --ca-url https://ca.example.com \
    --root /path/to/root_ca.crt
'''

Print the federated roots using flags set by <bigfoot ca bootstrap>:
'''
$ bigfoot ca federation
'''`,
		Flags: []cli.Flag{
			flags.CaURL,
			flags.Force,
			flags.Root,
			flags.Context,
		},
	}
}

func rootsAction(ctx *cli.Context) error {
	return rootsAndFederationFlow(ctx, rootsFlow)
}

func federationAction(ctx *cli.Context) error {
	return rootsAndFederationFlow(ctx, federationFlow)
}

func rootsAndFederationFlow(ctx *cli.Context, typ flowType) error {
	if err := errs.MinMaxNumberOfArguments(ctx, 0, 1); err != nil {
		return err
	}

	caURL, err := flags.ParseCaURL(ctx)
	if err != nil {
		return err
	}

	root := ctx.String("root")
	if root == "" {
		root = pki.GetRootCAPath()
		if _, err := os.Stat(root); err != nil {
			return errs.RequiredFlag(ctx, "root")
		}
	}

	client, err := cautils.NewOnlineClient(ctx, caURL, ca.WithRootFile(root))
	if err != nil {
		return err
	}

	var certs []api.Certificate
	switch typ {
	case intermediatesFlow:
		if ctx.String("ca-root") == "" {
			return errs.RequiredFlag(ctx, "ca-root")
		}
		trust, err := pemutil.ReadCertificateBundle(ctx.String("ca-root"))
		if err != nil {
			return err
		}
		result, err := client.IntermediatesWithContext(context.Background(), trust, ctx.Bool("pem"))
		if err != nil {
			return err
		}
		certs = result.Certificates
	case rootsFlow:
		roots, err := client.RootsBundleWithContext(context.Background(), ctx.Bool("pem"))
		if err != nil {
			return err
		}
		certs = roots.Certificates
	case federationFlow:
		federation, err := client.FederationBundleWithContext(context.Background())
		if err != nil {
			return err
		}
		certs = federation.Certificates
	default:
		return errors.New("unknown flow type: this should not happen")
	}

	var data []byte
	for _, cert := range certs {
		block, err := pemutil.Serialize(cert.Certificate)
		if err != nil {
			return err
		}
		data = append(data, pem.EncodeToMemory(block)...)
	}

	if outFile := ctx.Args().Get(0); outFile != "" {
		if err := fileutil.WriteFile(outFile, data, 0o600); err != nil {
			return err
		}

		switch typ {
		case intermediatesFlow:
			ui.Printf("Verified intermediate certificates saved in %s.\n", outFile)
		case rootsFlow:
			ui.Printf("The root certificate bundle has been saved in %s.\n", outFile)
		case federationFlow:
			ui.Printf("The federation certificate bundle has been saved in %s.\n", outFile)
		default:
			return errors.New("unknown flow type: this should not happen")
		}
	} else {
		fmt.Print(string(data))
	}
	return nil
}
