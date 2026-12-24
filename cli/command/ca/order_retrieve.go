package ca

import (
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

// Use the same context defaults for both recovery entry points. In
// particular, ca init writes ca-url and ca-config for issuance. An explicit
// incompatible command-line option must still reach the rejection checks.
func certificateWithRecovery() cli.Command {
	cmd := certificateCommand()
	step.SetEnvVar(&cmd)
	applyDefaults := cmd.Before
	recovery := retrieveOrderCommand()
	step.SetEnvVar(&recovery)
	cmd.Before = func(ctx *cli.Context) error {
		if !ctx.Bool("retrieve-order") {
			return applyDefaults(ctx)
		}
		flags := ctx.Command.Flags
		ctx.Command.Flags = recovery.Flags
		defer func() { ctx.Command.Flags = flags }()
		return applyDefaults(ctx)
	}
	return cmd
}

func retrieveOrderCommand() cli.Command {
	cmd := cli.Command{
		Name:      "retrieve",
		Usage:     "verify and install an existing order without new issuance",
		UsageText: "bigfoot ca acme order retrieve <subject> <certificate> <key-or-signed-csr> --order-file file --acme url --acme-account-file file --root file --ca-root file",
		Action:    command.ActionFunc(retrieveOrderAction),
	}
	for _, flag := range certificateCommand().Flags {
		name, _, _ := strings.Cut(flag.GetName(), ",")
		switch name {
		case "expected-eku", "order-file", "previous-certificate", "order-json", "acme", "root", "ca-root", "acme-account-file", "acme-account-password-file", "password-file", "san", "provisioner", "kty", "crv", "size", "context":
			cmd.Flags = append(cmd.Flags, flag)
		}
	}
	cmd.Flags = append(cmd.Flags, cautils.TransportFlags()...)
	return cmd
}
