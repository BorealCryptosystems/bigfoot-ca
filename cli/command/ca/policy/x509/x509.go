package x509

import (
	"context"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/policy/policycontext"
)

// Command returns the x509 subcommand.
func Command(ctx context.Context) cli.Command {
	ctx = policycontext.WithX509Policy(ctx)
	return cli.Command{
		Name:        "x509",
		Usage:       "manage X.509 certificate issuance policies",
		UsageText:   `**bigfoot ca policy <scope> x509** <subcommand> [arguments] [global-flags] [subcommand-flags]`,
		Description: `**bigfoot ca policy <scope> x509** command group provides facilities for managing X.509 certificate issuance policies.`,
		Subcommands: cli.Commands{
			allowCommand(ctx),
			denyCommand(ctx),
			wildcardsCommand(ctx),
		},
	}
}
