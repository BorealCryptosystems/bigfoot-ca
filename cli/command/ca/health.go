package ca

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
)

func healthCommand() cli.Command {
	return cli.Command{
		Name:   "health",
		Action: healthAction,
		Usage:  "get the status of the CA",
		UsageText: `**bigfoot ca health**
[**--ca-url**=<uri>] [**--root**=<file>] [**--context**=<name>]
[**--client-cert**=<file> **--client-key**=<file>]`,
		Description: `**bigfoot ca health** makes an API request to the /health
endpoint of the Step CA to check if it is running. If the CA is healthy, the
response will be 'ok'.

## EXAMPLES

Using the required flags:
'''
$ bigfoot ca health --ca-url https://ca.example.com:8080 --root path/to/root_ca.crt
ok
'''

With the required flags preconfigured:

**--ca-url** is set using environment variables (as BIGFOOT_CA_URL) or the default
configuration file in <$BIGFOOTPATH/config/defaults.json>.

**--root** is set using environment variables (as BIGFOOT_ROOT), the default
configuration file in <$BIGFOOTPATH/config/defaults.json> or the default root
certificate located in <$BIGFOOTPATH/certs/root_ca.crt>

'''
$ bigfoot ca health
ok
'''

For an API listener requiring client authentication, provide both
**--client-cert** and **--client-key** (or BIGFOOT_HEALTH_CLIENT_CERT and
BIGFOOT_HEALTH_CLIENT_KEY). The pair must be readable by this process.
The root certificate still verifies the CA server.`,
		Flags: []cli.Flag{
			flags.CaURL,
			flags.Root,
			flags.Context,
			cli.StringFlag{Name: "client-cert", EnvVar: "BIGFOOT_HEALTH_CLIENT_CERT", Usage: "Client certificate PEM for an mTLS health request"},
			cli.StringFlag{Name: "client-key", EnvVar: "BIGFOOT_HEALTH_CLIENT_KEY", Usage: "Client private key PEM for an mTLS health request"},
		},
	}
}

func healthAction(ctx *cli.Context) error {
	if err := errs.NumberOfArguments(ctx, 0); err != nil {
		return err
	}

	caURL, err := flags.ParseCaURL(ctx)
	if err != nil {
		return err
	}

	root := ctx.String("root")
	// Prepare client for bootstrap or provisioning tokens
	if root == "" {
		root = pki.GetRootCAPath()
		if _, err := os.Stat(root); err != nil {
			return errs.RequiredFlag(ctx, "root")
		}
	}

	var options []ca.ClientOption
	options = append(options, ca.WithRootFile(root))
	certPath, keyPath := ctx.String("client-cert"), ctx.String("client-key")
	if (certPath == "") != (keyPath == "") {
		return fmt.Errorf("client-cert and client-key must be provided together")
	}
	if certPath != "" {
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return fmt.Errorf("load health client certificate and key: %w", err)
		}
		options = append(options, ca.WithCertificate(certificate))
	}

	caClient, err := ca.NewClient(caURL, options...)
	if err != nil {
		return err
	}
	r, err := caClient.HealthWithContext(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("%v\n", r.Status)
	return nil
}
