package acme

import (
	"context"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/policy/actions"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/policy/policycontext"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/policy/x509"
)

// Command returns the ACME account policy subcommand.
func Command(ctx context.Context) cli.Command {
	ctx = policycontext.WithACMEPolicyLevel(ctx)
	return cli.Command{
		Name:      "acme",
		Usage:     "manage certificate issuance policies for ACME accounts.",
		UsageText: "**bigfoot ca policy acme** <subcommand> [arguments] [global-flags] [subcommand-flags]",
		Description: `**bigfoot ca policy acme** command group provides facilities for managing certificate issuance policies for ACME accounts.

Select the ACME provisioner and an external account binding by ID or reference. The administrative API must be enabled and the caller authorized.

`,
		Subcommands: cli.Commands{
			actions.ViewCommand(ctx),
			actions.RemoveCommand(ctx),
			x509.Command(ctx),
		},
	}
}
