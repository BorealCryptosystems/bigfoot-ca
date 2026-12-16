package policy

import (
	"context"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/policy/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/policy/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/policy/provisioner"
)

// Command returns the policy subcommand.
func Command() cli.Command {
	ctx := context.Background()
	return cli.Command{
		Name:        "policy",
		Usage:       "manage certificate issuance policies",
		UsageText:   "**bigfoot ca policy** <subcommand> [arguments] [global-flags] [subcommand-flags]",
		Description: `**bigfoot ca policy** command group provides facilities for managing certificate issuance policies.`,
		Subcommands: cli.Commands{
			authority.Command(ctx),
			provisioner.Command(ctx),
			acme.Command(ctx),
		},
	}
}
